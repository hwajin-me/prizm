import XCTest
@testable import VaultPass

/// Policy for "Sign in with" automation: which links qualify, and how a flow is bound to its
/// tab, origin, steps, lifetime and vault generation.
final class SafariSignInFlowTests: XCTestCase {
    private let shop = "https://shop.test"
    private let google = "https://accounts.google.com"

    private func login(_ id: String, uri: String, username: String? = "alice@example.com", password: String? = "pw",
                       totp: String? = nil, signIn: String? = nil, reprompt: Int = 0, hidden: Bool = false,
                       match: URIMatchType = .host) -> VaultItem {
        let fields = signIn.map { [CustomField(name: ItemMetadata.signInName, value: $0, type: .text, linkedId: nil)] } ?? []
        return VaultItem(id: id, name: id, isFavorite: false, isDeleted: false, creationDate: Date(), revisionDate: Date(),
                         content: .login(LoginContent(username: username, password: password, uris: [.init(uri: uri, matchType: match)],
                                                      totp: totp, notes: nil, customFields: fields)),
                         reprompt: reprompt, organizationId: hidden ? "org" : nil,
                         access: hidden ? ItemAccess(viewPassword: false) : .unrestricted)
    }
    private func items(provider: VaultItem? = nil, site: VaultItem? = nil) -> [VaultItem] {
        [site ?? login("site", uri: shop, username: nil, password: nil, signIn: "item:google"),
         provider ?? login("google", uri: google)]
    }
    private func data(_ object: [String: Any]) throws -> Data {
        var value = object
        value["version"] = 1
        return try JSONSerialization.data(withJSONObject: value)
    }
    private func send(_ flows: SafariSignInFlows, _ object: [String: Any], items: [VaultItem], generation: UInt64 = 1,
                      now: Date = Date(), code: String = "123456") async throws -> [String: Any] {
        let reply = try await flows.handle(data(object), generation: generation, items: items, collections: [], now: now,
                                           oneTimeCode: { _ in code })
        return try XCTUnwrap(JSONSerialization.jsonObject(with: reply) as? [String: Any])
    }
    private func start(_ flows: SafariSignInFlows, items: [VaultItem], tab: Int = 1, now: Date = Date()) async throws -> String {
        let reply = try await send(flows, ["action": "signInStart", "tabID": tab, "origin": shop, "itemID": "site"], items: items, now: now)
        XCTAssertEqual(reply["status"] as? String, "ok")
        XCTAssertEqual(reply["provider"] as? String, "google")
        return try XCTUnwrap(reply["flow"] as? String)
    }
    private func step(_ flow: String, _ step: String, tab: Int = 1, origin: String? = nil) -> [String: Any] {
        ["action": "signInStep", "flow": flow, "tabID": tab, "origin": origin ?? google, "step": step]
    }

    // MARK: - Messages

    func testRequestShapeIsStrict() throws {
        XCTAssertNoThrow(try SafariSignInRequest.decode(data(["action": "signInOptions", "tabID": 1, "origin": shop])))
        XCTAssertNoThrow(try SafariSignInRequest.decode(data(["action": "signInStart", "tabID": 1, "origin": "http://localhost", "itemID": "a"])))
        XCTAssertNoThrow(try SafariSignInRequest.decode(data(step("f", "password"))))
        XCTAssertNoThrow(try SafariSignInRequest.decode(data(["action": "signInEnd", "tabID": 1, "flow": "f", "outcome": "success"])))
        let bad: [[String: Any]] = [
            ["action": "signInStart", "tabID": 1, "origin": shop],                                  // missing item
            ["action": "signInStart", "tabID": 1, "origin": shop, "itemID": "a", "step": "password"], // extra field
            ["action": "signInStep", "tabID": 1, "origin": google, "flow": "f", "step": "consent"],  // unknown step
            ["action": "signInStep", "tabID": 1, "origin": google, "flow": "f", "step": "password", "password": "x"],
            ["action": "signInBind", "tabID": 1, "flow": "f", "childTabID": 1],                     // child is the same tab
            ["action": "signInStart", "tabID": 1, "origin": "http://shop.test", "itemID": "a"],     // plain HTTP
            ["action": "signInStart", "tabID": 1, "origin": "https://shop.test/path", "itemID": "a"],
            ["action": "signInStart", "tabID": -1, "origin": shop, "itemID": "a"],
            ["action": "fill", "tabID": 1, "origin": shop, "itemID": "a"],
            ["action": "signInEnd", "tabID": 1, "flow": "f", "outcome": "maybe"],
            ["action": "signInEnd", "tabID": 1, "flow": String(repeating: "f", count: 65), "outcome": "success"]
        ]
        for object in bad { XCTAssertThrowsError(try SafariSignInRequest.decode(data(object)), "\(object)") }
        XCTAssertTrue(SafariSignInRequest.isSignIn(try data(["action": "signInStep"])))
        XCTAssertFalse(SafariSignInRequest.isSignIn(try data(["action": "fill"])))
    }

    // MARK: - Which links qualify

    func testResolutionRequiresOneHopViewableProviderOnAllowlistedOrigin() {
        func resolve(_ list: [VaultItem]) -> Result<SafariSignInFlows.Resolution, SafariSignInRefusal> {
            let byID = Dictionary(uniqueKeysWithValues: list.map { ($0.id, $0) })
            return SafariSignInFlows.resolve(list[0], find: { byID[$0] }, collections: [])
        }
        XCTAssertEqual(resolve(items()), .success(.init(providerItem: "google", provider: .google)))
        XCTAssertEqual(resolve(items(provider: login("google", uri: google, reprompt: 1))), .failure(.reprompt))
        XCTAssertEqual(resolve(items(site: login("site", uri: shop, signIn: "item:google", reprompt: 1))), .failure(.reprompt))
        XCTAssertEqual(resolve(items(provider: login("google", uri: google, hidden: true))), .failure(.hidden))
        // Base-domain rule: the provider's sign-in host or a parent of it names exactly one provider.
        for (uri, provider) in [("https://google.com", SafariSignInProvider.google), ("https://accounts.google.com", .google),
                                ("https://github.com", .github), ("https://live.com", .microsoft),
                                ("https://microsoftonline.com", .microsoft), ("https://line.me", .line)] {
            XCTAssertEqual(resolve(items(provider: login("google", uri: uri, match: .domain))),
                           .success(.init(providerItem: "google", provider: provider)), uri)
        }
        // Siblings, http, look-alikes, other suffixes, or two providers at once: refused.
        for uri in ["https://mail.google.com", "http://accounts.google.com", "http://google.com", "https://accounts.google.com.evil.test",
                    "https://accounts-google.com", "https://alice.github.io", "https://google.co.kr"] {
            XCTAssertEqual(resolve(items(provider: login("google", uri: uri, match: .domain))), .failure(.uri), uri)
        }
        // A `.host` rule still needs the exact sign-in host.
        XCTAssertEqual(resolve(items(provider: login("google", uri: "https://google.com"))), .failure(.uri))
        let both = VaultItem(id: "google", name: "google", isFavorite: false, isDeleted: false, creationDate: Date(), revisionDate: Date(),
                             content: .login(LoginContent(username: "a", password: "pw",
                                                          uris: [.init(uri: "https://google.com", matchType: .domain),
                                                                 .init(uri: "https://github.com", matchType: .domain)],
                                                          totp: nil, notes: nil, customFields: [])))
        XCTAssertEqual(resolve(items(provider: both)), .failure(.uri))
        XCTAssertEqual(resolve([login("site", uri: shop, signIn: "item:missing")]), .failure(.link))
        XCTAssertEqual(resolve([login("site", uri: shop, signIn: "item:sso"), login("sso", uri: "https://sso.test", signIn: "item:google"),
                                login("google", uri: google)]), .failure(.chain))
        // Apple qualifies, but only for pressing the button.
        XCTAssertEqual(resolve([login("site", uri: shop, signIn: "item:apple"), login("apple", uri: "https://appleid.apple.com")]),
                       .success(.init(providerItem: "apple", provider: .apple)))
        XCTAssertFalse(SafariSignInProvider.apple.fillsCredentials)
        // Only a provider's name, or a provider without a fixed origin: press, never fill.
        for (text, provider) in [("Okta", SafariSignInProvider.okta), ("Google", .google), ("카카오", .kakao), ("LinkedIn", .linkedin), ("PASS", .pass)] {
            let resolved = resolve([login("site", uri: shop, password: nil, signIn: text)])
            XCTAssertEqual(resolved, .success(.init(providerItem: nil, provider: provider)), text)
        }
        XCTAssertEqual(resolve([login("site", uri: shop, signIn: "My cousin’s account")]), .failure(.link))
        XCTAssertEqual(resolve([login("site", uri: shop, signIn: "item:Okta"), login("Okta", uri: "https://corp.okta.com")]),
                       .success(.init(providerItem: nil, provider: .okta)))
    }

    func testAPressOnlyFlowReleasesNothing() async throws {
        let flows = SafariSignInFlows()
        let list = [login("site", uri: shop, username: "ann", password: nil, signIn: "Google")]
        let options = try await send(flows, ["action": "signInOptions", "tabID": 1, "origin": shop], items: list)
        XCTAssertEqual((options["items"] as? [[String: Any]])?.first?["fills"] as? Bool, false)
        let started = try await send(flows, ["action": "signInStart", "tabID": 1, "origin": shop, "itemID": "site"], items: list)
        XCTAssertEqual(started["fills"] as? Bool, false)
        let reply = try await send(flows, step(try XCTUnwrap(started["flow"] as? String), "username"), items: list)
        XCTAssertEqual(reply["status"] as? String, "rejected")
        XCTAssertNil(reply["fields"])
    }

    /// The starting site: same host or a saved parent; a sibling subdomain never starts a flow.
    func testSiteMustBeTheSameHostOrASavedParent() {
        func site(_ uri: String) -> VaultItem { login("site", uri: uri, username: nil, password: nil, signIn: "item:google", match: .domain) }
        XCTAssertTrue(SafariSignInFlows.siteMatches(site("https://www.example.com"), origin: "https://www.example.com"))
        XCTAssertTrue(SafariSignInFlows.siteMatches(site("https://example.com"), origin: "https://www.example.com"))
        XCTAssertFalse(SafariSignInFlows.siteMatches(site("https://mail.example.com"), origin: "https://www.example.com"))
        XCTAssertFalse(SafariSignInFlows.siteMatches(site("https://example.com.evil.test"), origin: "https://example.com"))
    }

    func testOptionsListOnlyThisSitesLinkedLogins() async throws {
        let flows = SafariSignInFlows()
        let list = items() + [login("other", uri: "https://other.test", password: nil, signIn: "item:google"),
                              login("locked", uri: shop, password: nil, signIn: "item:google", reprompt: 1),
                              login("own", uri: shop, signIn: "item:google")]
        let reply = try await send(flows, ["action": "signInOptions", "tabID": 1, "origin": shop], items: list)
        let rows = try XCTUnwrap(reply["items"] as? [[String: Any]])
        // "own" has a password of its own: it is filled directly, not through the provider.
        XCTAssertEqual(rows.map { $0["id"] as? String }, ["site", "locked"])
        XCTAssertEqual(rows[0]["provider"] as? String, "google")
        XCTAssertEqual(rows[0]["ready"] as? Bool, true)
        XCTAssertEqual(rows[1]["reason"] as? String, "reprompt")
        XCTAssertNil(rows[1]["provider"])
        XCTAssertFalse(String(decoding: try JSONSerialization.data(withJSONObject: reply), as: UTF8.self).contains("alice"))
    }

    // MARK: - Flow binding

    func testStepsReleaseOneValueEachOnlyOnTheProviderOrigin() async throws {
        let flows = SafariSignInFlows()
        let list = items(provider: login("google", uri: google, totp: "JBSWY3DPEHPK3PXP"))
        let started = try await send(flows, ["action": "signInStart", "tabID": 1, "origin": shop, "itemID": "site"], items: list)
        XCTAssertEqual(started["otp"] as? Bool, true)
        let flow = try XCTUnwrap(started["flow"] as? String)
        // A code before the password is refused and ends the flow.
        var reply = try await send(flows, step(flow, "otp"), items: list)
        XCTAssertEqual(reply["status"] as? String, "rejected")
        let second = try await start(flows, items: list)
        reply = try await send(flows, step(second, "account"), items: list)
        XCTAssertEqual((reply["fields"] as? [String: String])?["username"], "alice@example.com")
        XCTAssertNil((reply["fields"] as? [String: String])?["current-password"])
        reply = try await send(flows, step(second, "password"), items: list)
        XCTAssertEqual((reply["fields"] as? [String: String])?["current-password"], "pw")
        reply = try await send(flows, step(second, "otp"), items: list, code: "654321")
        XCTAssertEqual(reply["fields"] as? [String: String], ["one-time-code": "654321"])
        XCTAssertFalse(String(decoding: try JSONSerialization.data(withJSONObject: reply), as: UTF8.self).contains("JBSWY3DPEHPK3PXP"))
    }

    func testReplayedStepIsRefusedAndEndsTheFlow() async throws {
        let flows = SafariSignInFlows()
        let flow = try await start(flows, items: items())
        _ = try await send(flows, step(flow, "password"), items: items())
        var reply = try await send(flows, step(flow, "password"), items: items())
        XCTAssertEqual(reply["status"] as? String, "used")
        reply = try await send(flows, step(flow, "username"), items: items())
        XCTAssertEqual(reply["status"] as? String, "expired")
        let activeCount = await flows.activeFlowCount
        XCTAssertEqual(activeCount, 0)
    }

    func testWrongAndLookAlikeOriginsAreRefused() async throws {
        for origin in ["https://accounts.google.com.evil.test", "https://accounts-google.com", "https://accounts.google.com:8443",
                       "https://shop.test", "https://login.live.com", "https://ACCOUNTS.google.com"] {
            let flows = SafariSignInFlows()
            let flow = try await start(flows, items: items())
            let reply = try await send(flows, step(flow, "password", origin: origin), items: items())
            XCTAssertEqual(reply["status"] as? String, "rejected", origin)
            let after = try await send(flows, step(flow, "password"), items: items())
            XCTAssertEqual(after["status"] as? String, "expired", origin)
        }
    }

    func testFlowExpiresAfterTwoMinutes() async throws {
        let flows = SafariSignInFlows()
        let now = Date()
        let flow = try await start(flows, items: items(), now: now)
        let reply = try await send(flows, step(flow, "username"), items: items(), now: now.addingTimeInterval(SafariSignInFlows.lifetime + 1))
        XCTAssertEqual(reply["status"] as? String, "expired")
    }

    func testLockAccountSwitchAndGenerationChangeEndFlows() async throws {
        let flows = SafariSignInFlows()
        var flow = try await start(flows, items: items())
        await flows.forget()
        var reply = try await send(flows, step(flow, "username"), items: items())
        XCTAssertEqual(reply["status"] as? String, "expired")
        flow = try await start(flows, items: items())
        reply = try await send(flows, step(flow, "username"), items: items(), generation: 2)
        XCTAssertEqual(reply["status"] as? String, "expired")
    }

    func testOtherTabsAndOnlyTheBoundWindowMayContinue() async throws {
        let flows = SafariSignInFlows()
        var flow = try await start(flows, items: items())
        var reply = try await send(flows, step(flow, "username", tab: 2), items: items())
        XCTAssertEqual(reply["status"] as? String, "rejected")
        flow = try await start(flows, items: items())
        // A second tab cannot bind itself, and only one window can be bound.
        reply = try await send(flows, ["action": "signInBind", "tabID": 5, "flow": flow, "childTabID": 6], items: items())
        XCTAssertEqual(reply["status"] as? String, "rejected")
        reply = try await send(flows, ["action": "signInBind", "tabID": 1, "flow": flow, "childTabID": 2], items: items())
        XCTAssertEqual(reply["status"] as? String, "ok")
        reply = try await send(flows, ["action": "signInBind", "tabID": 1, "flow": flow, "childTabID": 3], items: items())
        XCTAssertEqual(reply["status"] as? String, "rejected")
        reply = try await send(flows, step(flow, "username", tab: 2), items: items())
        XCTAssertEqual(reply["status"] as? String, "ok")
        reply = try await send(flows, step(flow, "password", tab: 1), items: items())
        XCTAssertEqual(reply["status"] as? String, "rejected")
    }

    /// The extension asks right before every fill; lock, generation change, another tab or an
    /// unreleased step make the answer "no" and end the flow.
    func testCheckConfirmsTheFlowRightBeforeAFill() async throws {
        let flows = SafariSignInFlows()
        func check(_ flow: String, _ step: String, tab: Int = 1, generation: UInt64 = 1) async throws -> String? {
            try await send(flows, ["action": "signInCheck", "flow": flow, "tabID": tab, "origin": google, "step": step],
                           items: items(), generation: generation)["status"] as? String
        }
        XCTAssertNoThrow(try SafariSignInRequest.decode(data(["action": "signInCheck", "tabID": 1, "flow": "f", "origin": google, "step": "password"])))
        var flow = try await start(flows, items: items())
        _ = try await send(flows, step(flow, "password"), items: items())
        var status = try await check(flow, "password")
        XCTAssertEqual(status, "ok")
        // Nothing is released by a check.
        let reply = try await send(flows, ["action": "signInCheck", "flow": flow, "tabID": 1, "origin": google, "step": "password"], items: items())
        XCTAssertNil(reply["fields"])
        status = try await check(flow, "username")
        XCTAssertEqual(status, "rejected")
        status = try await check(flow, "password")
        XCTAssertEqual(status, "expired")
        flow = try await start(flows, items: items())
        _ = try await send(flows, step(flow, "password"), items: items())
        await flows.forget()
        status = try await check(flow, "password")
        XCTAssertEqual(status, "expired")
        flow = try await start(flows, items: items())
        _ = try await send(flows, step(flow, "password"), items: items())
        status = try await check(flow, "password", generation: 2)
        XCTAssertEqual(status, "expired")
        flow = try await start(flows, items: items())
        _ = try await send(flows, step(flow, "password"), items: items())
        status = try await check(flow, "password", tab: 2)
        XCTAssertEqual(status, "rejected")
    }

    func testANewStartReplacesTheEarlierFlowAndEndIsBoundToTheTab() async throws {
        let flows = SafariSignInFlows()
        let first = try await start(flows, items: items())
        let second = try await start(flows, items: items(), tab: 4)
        var reply = try await send(flows, step(first, "username"), items: items())
        XCTAssertEqual(reply["status"] as? String, "expired")
        _ = try await send(flows, ["action": "signInEnd", "tabID": 9, "flow": second, "outcome": "cancelled"], items: items())
        var activeCount = await flows.activeFlowCount
        XCTAssertEqual(activeCount, 1)
        reply = try await send(flows, ["action": "signInEnd", "tabID": 4, "flow": second, "outcome": "success"], items: items())
        XCTAssertEqual(reply["status"] as? String, "ok")
        activeCount = await flows.activeFlowCount
        XCTAssertEqual(activeCount, 0)
    }

    func testRepromptHiddenAndForeignStartsAreRefused() async throws {
        let flows = SafariSignInFlows()
        var reply = try await send(flows, ["action": "signInStart", "tabID": 1, "origin": shop, "itemID": "site"],
                                   items: items(provider: login("google", uri: google, reprompt: 1)))
        XCTAssertEqual(reply["status"] as? String, "reprompt")
        reply = try await send(flows, ["action": "signInStart", "tabID": 1, "origin": shop, "itemID": "site"],
                               items: items(provider: login("google", uri: google, hidden: true)))
        XCTAssertEqual(reply["status"] as? String, "hidden")
        // The site login must belong to the page the flow starts from.
        reply = try await send(flows, ["action": "signInStart", "tabID": 1, "origin": "https://other.test", "itemID": "site"], items: items())
        XCTAssertEqual(reply["status"] as? String, "rejected")
        // Re-prompt switched on after the start: the next step is refused.
        let flow = try await start(flows, items: items())
        reply = try await send(flows, step(flow, "password"), items: items(provider: login("google", uri: google, reprompt: 1)))
        XCTAssertEqual(reply["status"] as? String, "rejected")
        // Apple never releases a value.
        let apple = [login("site", uri: shop, username: nil, password: nil, signIn: "item:apple"), login("apple", uri: "https://appleid.apple.com")]
        let started = try await send(flows, ["action": "signInStart", "tabID": 1, "origin": shop, "itemID": "site"], items: apple)
        let appleFlow = try XCTUnwrap(started["flow"] as? String)
        reply = try await send(flows, step(appleFlow, "password", origin: "https://appleid.apple.com"), items: apple)
        XCTAssertEqual(reply["status"] as? String, "rejected")
    }
}
