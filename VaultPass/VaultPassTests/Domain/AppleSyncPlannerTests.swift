import XCTest
@testable import VaultPass

/// A deterministic stand-in for the keyed digest. The real one is an HMAC; the planner only
/// needs equal inputs to give equal outputs and different inputs different ones.
nonisolated struct PlainTestHasher: AppleSyncKeyedHasher {
    func digest(_ value: String, domain: String) -> String { domain + "|" + value }
}

final class AppleSyncPlannerTests: XCTestCase {
    private let t0 = Date(timeIntervalSinceReferenceDate: 1_000)
    private let t1 = Date(timeIntervalSinceReferenceDate: 2_000)
    private let hasher = PlainTestHasher()

    private func login(_ id: String, name: String = "Example", user: String? = "alice", password: String? = "one",
                       site: String = "https://example.com/login", notes: String? = nil, totp: String? = nil,
                       revision: Date? = nil, deleted: Bool = false, reprompt: Int = 0,
                       access: ItemAccess = .unrestricted, organization: String? = nil,
                       custom: [CustomField] = []) -> VaultItem {
        VaultItem(id: id, name: name, isFavorite: false, isDeleted: deleted, creationDate: t0,
                  revisionDate: revision ?? t0,
                  content: .login(LoginContent(username: user, password: password,
                                               uris: [LoginURI(uri: site, matchType: nil)], totp: totp, notes: notes,
                                               customFields: custom)),
                  reprompt: reprompt, organizationId: organization, access: access)
    }

    private func incoming(_ item: VaultItem, key: String? = nil) -> AppleSyncIncomingItem {
        AppleSyncIncomingItem(id: "in-" + item.id, item: item, exchangeKey: key)
    }

    /// The link a completed sync would have left for `item`.
    private func link(_ item: VaultItem, key: String? = nil) -> AppleSyncLink {
        let fields = AppleSyncFields(item)!
        return AppleSyncLink(itemID: item.id, exchangeKey: key.map { hasher.digest($0, domain: AppleSyncPlanner.exchangeDomain) },
                             appleKeys: fields.matchKeys.map { hasher.digest($0, domain: AppleSyncPlanner.matchDomain) },
                             base: AppleSyncPlanner.fingerprints(fields, hasher: hasher), vaultpassRevision: item.revisionDate,
                             syncedAt: t0)
    }

    private func plan(vaultpass: [VaultItem], apple: [AppleSyncIncomingItem], links: [AppleSyncLink] = []) -> AppleSyncPlan {
        AppleSyncPlanner.plan(vaultpass: vaultpass, collections: [], incoming: apple,
                              state: AppleSyncState(links: links), hasher: hasher)
    }

    private func row(_ plan: AppleSyncPlan, _ kind: AppleSyncRow.Kind) -> AppleSyncRow? {
        plan.rows.first { $0.kind == kind }
    }

    // MARK: Fields

    func testFieldsAreCanonicalSoARoundTripThroughApplePasswordsLooksEqual() {
        let vaultpass = login("p", site: "https://www.Example.com/login?next=1", notes: "a\r\nb\n")
        let apple = login("a", site: "example.com", notes: "a\nb")
        XCTAssertEqual(AppleSyncFields(vaultpass), AppleSyncFields(apple))
        XCTAssertEqual(AppleSyncFields(vaultpass)?.matchKeys, ["example.com\nalice"])
        XCTAssertNil(AppleSyncFields(VaultItem(id: "n", name: "n", isFavorite: false, isDeleted: false, creationDate: t0,
            revisionDate: t0, content: .secureNote(SecureNoteContent(notes: "x", customFields: [])))),
                     "Only logins take part")
    }

    func testUnicodeFormsOfTextAreEqualButPasswordsStayByteExact() {
        let composed = "Caf\u{E9}", decomposed = "Cafe\u{301}"
        let a = AppleSyncFields(login("a", name: composed, user: composed, password: composed))!
        let b = AppleSyncFields(login("b", name: decomposed, user: decomposed, password: decomposed))!
        XCTAssertTrue(a.same(.title, as: b))
        XCTAssertTrue(a.same(.username, as: b))
        XCTAssertFalse(a.same(.password, as: b), "A password that only looks the same is a different password")
        XCTAssertEqual(AppleSyncPlanner.fingerprints(a, hasher: hasher)["title"], AppleSyncPlanner.fingerprints(b, hasher: hasher)["title"])
    }

    // MARK: Three-way compare

    func testEqualOnBothSidesIsUnchanged() {
        let item = login("p")
        let result = plan(vaultpass: [item], apple: [incoming(login("x"), key: "k")], links: [link(item, key: "k")])
        XCTAssertEqual(result.rows.map(\.kind), [.unchanged])
    }

    func testChangeOnOneSideFlowsToTheOther() {
        let base = login("p")
        let appleChanged = plan(vaultpass: [base], apple: [incoming(login("x", password: "two"), key: "k")],
                                links: [link(base, key: "k")])
        XCTAssertEqual(appleChanged.rows.first?.kind, .update)
        XCTAssertEqual(appleChanged.rows.first?.toVaultPass, [.password])
        XCTAssertEqual(appleChanged.rows.first?.toApple, [])

        let vaultpassChanged = plan(vaultpass: [login("p", notes: "mine", revision: t1)], apple: [incoming(login("x"), key: "k")],
                                links: [link(base, key: "k")])
        XCTAssertEqual(vaultpassChanged.rows.first?.kind, .update)
        XCTAssertEqual(vaultpassChanged.rows.first?.toApple, [.notes])
        XCTAssertEqual(vaultpassChanged.rows.first?.toVaultPass, [])
    }

    func testDifferentChangesOnBothSidesConflictButTheSameChangeConverges() {
        let base = login("p")
        let conflict = plan(vaultpass: [login("p", password: "vaultpass", revision: t1)],
                            apple: [incoming(login("x", password: "apple"), key: "k")], links: [link(base, key: "k")])
        XCTAssertEqual(conflict.rows.first?.kind, .conflict)
        XCTAssertEqual(conflict.rows.first?.conflicts, [.password])

        let same = plan(vaultpass: [login("p", password: "same", revision: t1)],
                        apple: [incoming(login("x", password: "same"), key: "k")], links: [link(base, key: "k")])
        XCTAssertEqual(same.rows.first?.kind, .unchanged)
        XCTAssertEqual(same.linkRefreshes.count, 1, "The agreed value becomes the new base without a write")
    }

    func testChangesToDifferentGroupsMergeWithoutConflict() {
        let base = login("p")
        let result = plan(vaultpass: [login("p", notes: "vaultpass note", revision: t1)],
                          apple: [incoming(login("x", password: "apple"), key: "k")], links: [link(base, key: "k")])
        XCTAssertEqual(result.rows.first?.kind, .update)
        XCTAssertEqual(result.rows.first?.toVaultPass, [.password])
        XCTAssertEqual(result.rows.first?.toApple, [.notes])
    }

    func testUnstableExchangeIDFallsBackToSiteAndUsername() {
        let item = login("p")
        let result = plan(vaultpass: [item], apple: [incoming(login("x", password: "two"), key: "new-id")],
                          links: [link(item, key: "old-id")])
        XCTAssertEqual(result.rows.first?.kind, .update)
        XCTAssertEqual(result.rows.first?.itemID, "p")
    }

    // MARK: New and missing

    func testNewOnEitherSide() {
        let result = plan(vaultpass: [login("p", site: "https://vaultpass.example")],
                          apple: [incoming(login("x", site: "https://apple.example"))])
        XCTAssertEqual(row(result, .newFromApple)?.incomingID, "in-x")
        XCTAssertEqual(row(result, .newInVaultPass)?.itemID, "p")
    }

    func testAPartialTransferNeverLooksLikeADeletion() {
        let item = login("p")
        let result = plan(vaultpass: [item], apple: [], links: [link(item, key: "k")])
        XCTAssertEqual(result.rows.map(\.kind), [.missingInApple])
        XCTAssertEqual(result.rows.first?.toApple, [], "Nothing is sent or deleted without a choice")
    }

    func testAnItemDeletedInVaultPassIsListedNotRecreated() {
        let item = login("p")
        let result = plan(vaultpass: [login("p", deleted: true)], apple: [incoming(login("x"), key: "k")],
                          links: [link(item, key: "k")])
        XCTAssertEqual(result.rows.map(\.kind), [.missingInVaultPass])
    }

    // MARK: Identity without a link

    func testIdenticalUnlinkedPairLinksButDifferentContentIsHeldAsPossibleDuplicate() {
        let identical = plan(vaultpass: [login("p")], apple: [incoming(login("x"))])
        XCTAssertEqual(identical.rows.map(\.kind), [.unchanged])
        XCTAssertEqual(identical.linkRefreshes.first?.itemID, "p")

        let different = plan(vaultpass: [login("p")], apple: [incoming(login("x", password: "other"))])
        XCTAssertEqual(different.rows.map(\.kind), [.possibleDuplicate])
        XCTAssertEqual(different.rows.first?.candidates, ["p"])
        XCTAssertTrue(different.linkRefreshes.isEmpty, "Never infer identity from differing content")
    }

    func testASiteAndUsernameSharedByALinkedAndAnUnlinkedItemGoesToReview() {
        // A is linked; B is a second VaultPass login for the same site and user. A transfer whose
        // exchange identity is unknown must not pick A by elimination and overwrite it with B's values.
        let linked = login("a", password: "a-password")
        let result = plan(vaultpass: [linked, login("b", password: "b-password")],
                          apple: [incoming(login("x", password: "b-password"), key: "unknown")],
                          links: [link(linked, key: "old")])
        XCTAssertEqual(result.rows.first?.kind, .possibleDuplicate)
        XCTAssertEqual(Set(result.rows.first?.candidates ?? []), ["a", "b"])
        XCTAssertTrue(result.linkRefreshes.isEmpty)
    }

    func testEveryWebsiteOfAnItemFindsIt() {
        let item = VaultItem(id: "p", name: "Example", isFavorite: false, isDeleted: false, creationDate: t0, revisionDate: t0,
            content: .login(LoginContent(username: "alice", password: "one",
                uris: [LoginURI(uri: "https://a.example", matchType: nil), LoginURI(uri: "https://z.example", matchType: nil)],
                totp: nil, notes: nil, customFields: [])))
        let base = link(item, key: "old")
        // Passwords kept only the second website and gave the item a new identity.
        let result = plan(vaultpass: [item], apple: [incoming(login("x", password: "two", site: "https://z.example"), key: "new")],
                          links: [base])
        XCTAssertEqual(result.rows.first?.itemID, "p")
        XCTAssertNotEqual(result.rows.first?.kind, .newFromApple)
    }

    func testManyItemsWithOneSiteAndUsernameShareOneLookup() {
        let vaultpass = (0..<400).map { login("p\($0)", password: "p\($0)") }
        let apple = (0..<400).map { incoming(login("a\($0)", password: "a\($0)")) }
        let result = plan(vaultpass: vaultpass, apple: apple)
        XCTAssertEqual(result.rows.count, 400, "Every VaultPass item is a candidate, so none is listed again as new")
        XCTAssertTrue(result.rows.allSatisfy { $0.kind == .possibleDuplicate && $0.candidates.count == 400 })
    }

    func testTwoAppleItemsForOneVaultPassItemAreBothHeld() {
        let result = plan(vaultpass: [login("p")], apple: [incoming(login("x")), incoming(login("y"))])
        XCTAssertEqual(result.rows.map(\.kind), [.possibleDuplicate, .possibleDuplicate])
        XCTAssertTrue(result.linkRefreshes.isEmpty)
    }

    // MARK: Pending sends

    func testASentChangeIsConfirmedWhenAppleShowsIt() {
        let base = login("p")
        let changed = login("p", password: "two", revision: t1)
        var sent = link(base, key: "k")
        sent.pending = AppleSyncPendingSend(fingerprints: AppleSyncPlanner.fingerprints(AppleSyncFields(changed)!, hasher: hasher),
                                            attemptID: UUID(), sentAt: t1, handedOff: true)
        let result = plan(vaultpass: [changed], apple: [incoming(login("x", password: "two"), key: "k")], links: [sent])
        XCTAssertEqual(result.rows.map(\.kind), [.unchanged])
        XCTAssertNil(result.linkRefreshes.first?.pending)
        XCTAssertEqual(result.linkRefreshes.first?.base[AppleSyncFieldGroup.password.rawValue],
                       hasher.digest("two", domain: "password"))
    }

    func testASentChangeAppleDidNotStoreIsResentOrHeldButNeverOverwritesVaultPass() {
        let base = login("p")
        let changed = login("p", password: "two", revision: t1)
        var sent = link(base, key: "k")
        sent.pending = AppleSyncPendingSend(fingerprints: AppleSyncPlanner.fingerprints(AppleSyncFields(changed)!, hasher: hasher),
                                            attemptID: UUID(), sentAt: t1, handedOff: false)
        // Apple still shows the old value: the send did not arrive. Send again.
        let unchanged = plan(vaultpass: [changed], apple: [incoming(login("x"), key: "k")], links: [sent])
        XCTAssertEqual(unchanged.rows.first?.kind, .update)
        XCTAssertEqual(unchanged.rows.first?.toApple, [.password])
        XCTAssertEqual(unchanged.rows.first?.toVaultPass, [])
        // Apple shows a third value: no winner is chosen.
        let other = plan(vaultpass: [changed], apple: [incoming(login("x", password: "three"), key: "k")], links: [sent])
        XCTAssertEqual(other.rows.first?.kind, .conflict)
    }

    // MARK: Holds

    func testPermissionsHoldItemsWithTheReason() {
        let hidden = login("h", site: "https://hidden.example", access: ItemAccess(viewPassword: false), organization: "org")
        let readOnlyBase = login("r", site: "https://ro.example", organization: "org")
        let readOnly = login("r", site: "https://ro.example", access: ItemAccess(edit: false), organization: "org")
        let result = plan(vaultpass: [hidden, readOnly],
                          apple: [incoming(login("x", password: "new", site: "https://ro.example"), key: "k")],
                          links: [link(readOnlyBase, key: "k")])
        let held = result.rows.filter { $0.kind == .held }
        XCTAssertEqual(Set(held.map(\.itemID)), ["h", "r"])
        XCTAssertTrue(held.allSatisfy { $0.reason?.isEmpty == false })
    }

    func testRepromptItemsAreMarked() {
        let result = plan(vaultpass: [login("p", reprompt: 1)], apple: [])
        XCTAssertEqual(result.rows.first?.kind, .newInVaultPass)
        XCTAssertEqual(result.rows.first?.needsMasterPassword, true)
    }

    // MARK: Applying Apple's values

    func testApplyingAppleGroupsKeepsEveryVaultPassOnlyField() {
        let custom = [CustomField(name: "PIN", value: "1234", type: .hidden, linkedId: nil)]
        let existing = login("p", site: "https://example.com/login", custom: custom)
        let apple = login("x", name: "Renamed", password: "two", site: "https://example.com", notes: "from apple")
        let merged = AppleSyncPlanner.applying([.password, .title, .sites], from: apple, to: existing)
        XCTAssertEqual(merged.name, "Renamed")
        guard case .login(let result) = merged.content else { return XCTFail("Expected login") }
        XCTAssertEqual(result.password, "two")
        XCTAssertNil(result.notes, "Notes were not chosen")
        XCTAssertEqual(result.customFields, custom)
        XCTAssertEqual(result.uris.map(\.uri), ["https://example.com/login"], "The same site keeps VaultPass's address")
        XCTAssertEqual(merged.id, "p")
    }

    // MARK: Status and reminders

    func testStatusCountsItemsWaitingToBeSent() {
        let synced = login("a")
        let changed = login("b", site: "https://b.example")
        var changedLink = link(changed, key: "kb")
        changedLink.base[AppleSyncFieldGroup.password.rawValue] = "stale"
        var state = AppleSyncState(links: [link(synced, key: "ka"), changedLink])
        state.lastSync = t1
        state.openReview = 2
        let status = AppleSyncPlanner.status(vaultpass: [synced, changed, login("c", site: "https://c.example")],
                                             collections: [], state: state, hasher: hasher)
        XCTAssertEqual(status.waitingToSend, 2, "One changed since the last sync, one never sent")
        XCTAssertEqual(status.toReview, 2)
        XCTAssertEqual(status.lastSync, t1)
    }

    func testReminderSchedule() {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(secondsFromGMT: 0)!
        let now = Date(timeIntervalSinceReferenceDate: 10_000_000)
        XCTAssertNil(AppleSyncReminder.off.nextDate(lastSync: now, waiting: 5, now: now, calendar: calendar))
        XCTAssertEqual(AppleSyncReminder.weekly.nextDate(lastSync: now, waiting: 0, now: now, calendar: calendar),
                       now.addingTimeInterval(7 * 86_400))
        XCTAssertNil(AppleSyncReminder.whenChangesWait.nextDate(lastSync: now, waiting: 0, now: now, calendar: calendar))
        let overdue = AppleSyncReminder.monthly.nextDate(lastSync: now.addingTimeInterval(-90 * 86_400), waiting: 0,
                                                         now: now, calendar: calendar)
        XCTAssertGreaterThan(overdue ?? .distantPast, now, "An overdue reminder is never scheduled in the past")
    }
}
