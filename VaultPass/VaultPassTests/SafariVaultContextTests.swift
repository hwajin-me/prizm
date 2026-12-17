import XCTest
@testable import VaultPass

/// Vault contexts in Safari: the window's choice, its lifetime, the app's ordering of listed
/// rows, and that nothing changes without contexts. No Safari, socket or App Group involved.
final class SafariVaultContextTests: XCTestCase {
    private static let work = VaultContext(id: "work", name: "Work", symbol: "briefcase",
                                           sources: [.organization(accountID: "acc", organizationID: "org1")])
    private static let personal = VaultContext(id: "personal", name: "Personal", symbol: "house",
                                               sources: [.personalVault(accountID: "acc")])
    private static let configuration = VaultContextConfiguration(
        contexts: [work, personal],
        rules: [VaultContextRule(pattern: "company.com", contextID: "work"), VaultContextRule(pattern: "*.bank.test", contextID: "personal")],
        defaultContextID: nil)

    // MARK: - Resolution

    func testTheWindowsChoiceOverridesTheSiteRules() {
        let byRule = SafariContextResolution.resolve(Self.configuration, choice: .automatic, host: "company.com")
        XCTAssertEqual(byRule.context?.id, "work")
        XCTAssertEqual(byRule.hint, "Work · company.com rule")
        let chosen = SafariContextResolution.resolve(Self.configuration, choice: .context(id: "personal"), host: "company.com")
        XCTAssertEqual(chosen.context?.id, "personal")
        XCTAssertEqual(chosen.hint, "Personal · chosen for this window")
        let none = SafariContextResolution.resolve(Self.configuration, choice: .noContext, host: "company.com")
        XCTAssertNil(none.context)
        XCTAssertEqual(none.hint, "No context · chosen for this window")
        // A context deleted since the window chose it: the rules decide again.
        XCTAssertEqual(SafariContextResolution.resolve(Self.configuration, choice: .context(id: "gone"), host: "company.com").context?.id, "work")
    }

    func testDefaultAndNoMatchingRule() {
        var configuration = Self.configuration
        XCTAssertEqual(SafariContextResolution.resolve(configuration, choice: .automatic, host: "shop.test").hint, "No context · no rule for this site")
        configuration.defaultContextID = "personal"
        let fallback = SafariContextResolution.resolve(configuration, choice: .automatic, host: "shop.test")
        XCTAssertEqual(fallback.context?.id, "personal")
        XCTAssertEqual(fallback.hint, "Personal · default")
        XCTAssertEqual(SafariContextResolution.resolve(configuration, choice: .automatic, host: "login.bank.test").hint, "Personal · *.bank.test rule")
    }

    @MainActor
    func testAWindowsChoiceEndsWhenTheWindowCloses() {
        let windows = SafariWindowContexts(choices: VaultContextWindowChoices())
        let first = SafariWindowID(rawValue: 1), second = SafariWindowID(rawValue: 2)
        windows.set(.context(id: "personal"), for: first)
        windows.set(.noContext, for: second)
        XCTAssertEqual(windows.choice(for: first), .context(id: "personal"))
        // Safari no longer lists the first window.
        windows.keepOnly([second])
        XCTAssertEqual(windows.choice(for: first), .automatic)
        XCTAssertEqual(windows.choice(for: second), .noContext, "Other windows keep theirs")
        XCTAssertEqual(windows.choice(for: nil), .automatic)
        // Choosing Automatic forgets the window too.
        windows.set(.automatic, for: second)
        XCTAssertEqual(windows.choice(for: second), .automatic)
    }

    // MARK: - App side: rows ordered by context

    private static func login(_ id: String, organization: String?, favorite: Bool = false) -> VaultItem {
        VaultItem(id: id, name: id, isFavorite: favorite, isDeleted: false, creationDate: .distantPast, revisionDate: .distantPast,
                  content: .login(LoginContent(username: id, password: "pw", uris: [LoginURI(uri: "https://company.com", matchType: nil)],
                                               totp: nil, notes: nil, customFields: [])),
                  organizationId: organization)
    }

    private static let items = [login("personal", organization: nil, favorite: true), login("work", organization: "org1")]

    private static func data(_ object: [String: Any]) throws -> Data {
        var value: [String: Any] = ["version": 1, "action": "summaries", "kind": "login", "origin": "https://company.com",
                                    "topOrigin": "https://company.com", "confirmHTTP": false, "confirmFrame": false, "tabID": 1, "frameID": 0]
        value.merge(object) { _, new in new }
        return try JSONSerialization.data(withJSONObject: value)
    }

    /// One listing: (item ID, grant) per row, in order.
    private func listed(_ session: SafariFillSession, context: String?, contexts: SafariContextState?) async throws -> [(id: String, grant: String)] {
        let request = try Self.data(context.map { ["context": $0] } ?? [:])
        let reply = try await session.handle(request, peerTrusted: true, generation: 1, items: Self.items, contexts: contexts)
        let rows = (try JSONSerialization.jsonObject(with: reply) as? [String: Any])?["items"] as? [[String: Any]] ?? []
        return rows.compactMap { row in (row["id"] as? String).flatMap { id in (row["requestID"] as? String).map { (id, $0) } } }
    }

    private func listedIDs(_ session: SafariFillSession, context: String?, contexts: SafariContextState?) async throws -> [String] {
        try await listed(session, context: context, contexts: contexts).map(\.id)
    }

    private func fill(_ session: SafariFillSession, item: String, grant: String, context: String?, contexts: SafariContextState?,
                      renew: Bool = false) async throws -> [String: Any] {
        var object: [String: Any] = ["action": "fill", "itemID": item, "requestID": grant]
        if let context { object["context"] = context }
        if renew { object["renew"] = true }
        let reply = try await session.handle(try Self.data(object), peerTrusted: true, generation: 1, items: Self.items, contexts: contexts)
        return try XCTUnwrap(JSONSerialization.jsonObject(with: reply) as? [String: Any])
    }

    private static var onlyWork: VaultContextConfiguration {
        var only = configuration
        only.contexts[0].onlyThisContext = true
        return only
    }

    func testRowsAreOrderedByTheContext() async throws {
        let session = SafariFillSession()
        let contexts = SafariContextState(configuration: Self.configuration, accountID: "acc")
        let plain = try await listedIDs(session, context: nil, contexts: contexts)
        XCTAssertEqual(plain, ["personal", "work"], "The usual order: the favorite first")
        let ordered = try await listedIDs(session, context: "work", contexts: contexts)
        XCTAssertEqual(ordered, ["work", "personal"])
        // "Only this context": the other logins are not listed, so they get no grant to fill with.
        let narrowed = try await listedIDs(session, context: "work", contexts: SafariContextState(configuration: Self.onlyWork, accountID: "acc"))
        XCTAssertEqual(narrowed, ["work"])
    }

    // MARK: - A grant is checked against the context again (red-team P1)

    func testSwitchingToOnlyAfterListingRefusesTheHiddenLogin() async throws {
        let session = SafariFillSession()
        let open = SafariContextState(configuration: Self.configuration, accountID: "acc")
        let rows = try await listed(session, context: nil, contexts: open)
        let personal = try XCTUnwrap(rows.first { $0.id == "personal" })
        // The window switches to "Work · only"; the old row's grant comes back.
        let strict = SafariContextState(configuration: Self.onlyWork, accountID: "acc")
        do {
            _ = try await fill(session, item: "personal", grant: personal.grant, context: "work", contexts: strict)
            XCTFail("A login the window's context now hides was filled")
        } catch {
            XCTAssertEqual(error as? SafariFillError, .noLongerListed)
        }
        // A login of that context still fills with its grant.
        let work = try XCTUnwrap(rows.first { $0.id == "work" })
        let filled = try await fill(session, item: "work", grant: work.grant, context: "work", contexts: strict)
        XCTAssertEqual(filled["status"] as? String, "ok")
    }

    func testAConfigurationChangedToOnlyRefusesARenewedGrantWithoutAContextInTheFill() async throws {
        let session = SafariFillSession()
        let rows = try await listed(session, context: "work", contexts: SafariContextState(configuration: Self.configuration, accountID: "acc"))
        let personal = try XCTUnwrap(rows.first { $0.id == "personal" })
        // Settings now make Work "only"; the fill names no context, so the listing's one counts.
        let strict = SafariContextState(configuration: Self.onlyWork, accountID: "acc")
        do {
            _ = try await fill(session, item: "personal", grant: personal.grant, context: nil, contexts: strict, renew: true)
            XCTFail("Renewal filled a login the listing's context now hides")
        } catch {
            XCTAssertEqual(error as? SafariFillError, .noLongerListed)
        }
    }

    func testRowActionsAreCheckedAgainstTheContextToo() async throws {
        let session = SafariFillSession()
        let rows = try await listed(session, context: "work", contexts: SafariContextState(configuration: Self.configuration, accountID: "acc"))
        let personal = try XCTUnwrap(rows.first { $0.id == "personal" })
        let request = try SafariFillRequest.decode(try Self.data(["action": "copy", "itemID": "personal", "requestID": personal.grant,
                                                                  "field": "username"]))
        do {
            _ = try await session.rowItem(request, generation: 1, items: Self.items,
                                          contexts: SafariContextState(configuration: Self.onlyWork, accountID: "acc"))
            XCTFail("A hidden login's value was offered")
        } catch {
            XCTAssertEqual(error as? SafariFillError, .noLongerListed)
        }
    }

    func testRowActionsAndIconsUseTheWindowsCurrentContext() async throws {
        let session = SafariFillSession()
        // Listed before the window picked a context: the grant itself names none.
        let rows = try await listed(session, context: nil, contexts: SafariContextState(configuration: Self.configuration, accountID: "acc"))
        let personal = try XCTUnwrap(rows.first { $0.id == "personal" })
        let strict = SafariContextState(configuration: Self.onlyWork, accountID: "acc")
        // The window now shows "Work · only": the request names it, and it wins over the grant's.
        let copy = try SafariFillRequest.decode(try Self.data(["action": "copy", "itemID": "personal", "requestID": personal.grant,
                                                               "field": "username", "context": "work"]))
        do {
            _ = try await session.rowItem(copy, generation: 1, items: Self.items, contexts: strict)
            XCTFail("A login the window's current context hides was copied")
        } catch {
            XCTAssertEqual(error as? SafariFillError, .noLongerListed)
        }
        let icons = try SafariFillRequest.decode(try Self.data(["action": "icons", "itemIDs": ["personal"],
                                                                "requestIDs": [personal.grant], "context": "work"]))
        let answered = try await session.iconItems(icons, generation: 1, items: Self.items, contexts: strict)
        XCTAssertEqual(answered.map(\.id), [], "No icon for a login the current context hides")
    }

    func testNothingChangesWithoutContexts() async throws {
        let empty = VaultContextConfiguration()
        let resolution = SafariContextResolution.resolve(empty, choice: .context(id: "work"), host: "company.com")
        XCTAssertNil(resolution.context)
        XCTAssertNil(resolution.hint, "No header hint")
        // A listing naming a context the app does not know (or no account) is ordered as usual.
        XCTAssertNil(SafariContextOrder.make(contextID: "work", configuration: empty, accountID: "acc"))
        XCTAssertNil(SafariContextOrder.make(contextID: "work", configuration: Self.configuration, accountID: nil))
        XCTAssertNil(SafariContextOrder.make(contextID: nil, configuration: Self.configuration, accountID: "acc"))
        let plain = try await listedIDs(SafariFillSession(), context: "work",
                                        contexts: SafariContextState(configuration: empty, accountID: "acc"))
        XCTAssertEqual(plain, ["personal", "work"])
    }

    func testOnlyListingsFillsRowActionsAndIconsMayNameAContext() {
        func request(_ action: String, context: String) -> Data {
            var object: [String: Any] = ["version": 1, "action": action, "kind": "login", "origin": "https://company.com",
                                         "topOrigin": "https://company.com", "confirmHTTP": false, "confirmFrame": false,
                                         "tabID": 1, "frameID": 0, "context": context]
            if action == "fill" { object["itemID"] = "work"; object["requestID"] = "r" }
            if action == "copy" || action == "reveal" { object["itemID"] = "work"; object["requestID"] = "r"; object["field"] = "password" }
            if action == "icons" { object["itemIDs"] = ["work"]; object["requestIDs"] = ["r"] }
            // swiftlint:disable:next force_try
            return try! JSONSerialization.data(withJSONObject: object)
        }
        XCTAssertNoThrow(try SafariFillRequest.decode(request("summaries", context: "work")))
        XCTAssertNoThrow(try SafariFillRequest.decode(request("fill", context: "work")))
        // Row actions and icons carry the window's current context so a switch is honoured at once.
        XCTAssertNoThrow(try SafariFillRequest.decode(request("copy", context: "work")))
        XCTAssertNoThrow(try SafariFillRequest.decode(request("reveal", context: "work")))
        XCTAssertNoThrow(try SafariFillRequest.decode(request("icons", context: "work")))
        XCTAssertThrowsError(try SafariFillRequest.decode(request("save", context: "work")))
        XCTAssertThrowsError(try SafariFillRequest.decode(request("summaries", context: String(repeating: "x", count: 65))))
    }
}
