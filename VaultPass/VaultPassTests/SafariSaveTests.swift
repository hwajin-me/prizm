import XCTest
@testable import VaultPass

/// Save Login and Generate Password from Safari: message limits, matching policy, the
/// coordinator's lifetime rules and the sheet's save paths. Nothing here touches real
/// defaults, the keychain or the general pasteboard.
@MainActor
final class SafariSaveTests: XCTestCase {
    private let origin = "https://example.test"

    private func data(_ changes: [String: Any]) throws -> Data {
        var value: [String: Any] = ["version": 1, "action": "save", "origin": origin, "topOrigin": origin, "kind": "login",
                                    "confirmHTTP": false, "confirmFrame": false, "frameID": 0, "username": "ann", "password": "pw"]
        value.merge(changes) { _, new in new }
        return try JSONSerialization.data(withJSONObject: value.filter { !($0.value is NSNull) })
    }
    private func request(_ changes: [String: Any] = [:]) throws -> SafariFillRequest {
        try SafariFillRequest.decode(data(changes))
    }
    private func login(_ id: String, name: String? = nil, username: String?, password: String?, uri: String? = nil,
                       reprompt: Int = 0, deleted: Bool = false) -> VaultItem {
        let content = LoginContent(username: username, password: password, uris: [.init(uri: uri ?? origin, matchType: .host)],
                                   totp: nil, notes: nil, customFields: [])
        return VaultItem(id: id, name: name ?? id, isFavorite: false, isDeleted: deleted, creationDate: Date(), revisionDate: Date(),
                         content: .login(content), reprompt: reprompt)
    }

    // MARK: - Messages

    func testSaveAndGenerateMessageLimits() throws {
        XCTAssertNoThrow(try request())
        XCTAssertNoThrow(try request(["action": "generate", "username": NSNull(), "password": NSNull(),
                                      "rules": "required: upper;", "minLength": 8, "maxLength": 64]))
        XCTAssertNoThrow(try request(["password": NSNull(), "saveToken": UUID().uuidString]))
        // Exactly one of a typed password and a generated-password token.
        XCTAssertThrowsError(try request(["saveToken": UUID().uuidString]))
        XCTAssertThrowsError(try request(["password": NSNull()]))
        XCTAssertThrowsError(try request(["password": String(repeating: "x", count: SafariSavePolicy.maxPassword + 1)]))
        XCTAssertThrowsError(try request(["username": String(repeating: "u", count: SafariSavePolicy.maxUsername + 1)]))
        XCTAssertThrowsError(try request(["username": "ann\nadmin"]))
        XCTAssertThrowsError(try request(["frameID": 3]))
        XCTAssertThrowsError(try request(["kind": "card"]))
        XCTAssertThrowsError(try request(["action": "generate", "maxLength": 5000]))
        XCTAssertThrowsError(try request(["action": "generate", "rules": String(repeating: "r", count: 513)]))
        // Fill and list requests may not smuggle credentials.
        XCTAssertThrowsError(try request(["action": "summaries", "password": NSNull()]))
        // HTTP pages may save (the sheet warns); foreign schemes may not.
        XCTAssertNoThrow(try request(["origin": "http://example.test", "topOrigin": "http://example.test"]))
        XCTAssertThrowsError(try request(["origin": "file:///", "topOrigin": "file:///"]))
    }

    func testBridgeStatusesCarryNoCredential() throws {
        XCTAssertEqual(SafariSaveReply.status(for: VaultAccessError.readOnly), "readOnly")
        XCTAssertEqual(SafariSaveReply.status(for: SafariSaveError.unsatisfiableRules), "unsatisfiable")
        XCTAssertEqual(SafariSaveReply.status(for: SafariFillError.invalid), "rejected")
        let reply = try JSONSerialization.jsonObject(with: SafariSaveReply.status("locked")) as? [String: Any]
        XCTAssertEqual(reply?.count, 2)
        XCTAssertEqual(reply?["status"] as? String, "locked")
    }

    // MARK: - Policy

    func testCandidatesDefaultTargetAndChanges() {
        let items = [login("b", name: "Beta", username: "Ann@Example.test", password: "old"),
                     login("a", name: "Alpha", username: "bob", password: "x"),
                     login("other", username: "ann@example.test", password: "y", uri: "https://other.test"),
                     login("gone", username: "ann@example.test", password: "z", deleted: true)]
        let candidates = SafariSavePolicy.candidates(items, origin: origin)
        XCTAssertEqual(candidates.map(\.id), ["a", "b"])
        XCTAssertEqual(SafariSavePolicy.defaultTarget(candidates, username: " ann@example.test ")?.id, "b")
        XCTAssertNil(SafariSavePolicy.defaultTarget(candidates, username: ""))
        XCTAssertEqual(SafariSavePolicy.changes(to: candidates[1], username: "Ann@Example.test", password: "new"), [.password])
        XCTAssertEqual(SafariSavePolicy.changes(to: candidates[0], username: "carol", password: "x"),
                       [.username(from: "bob", to: "carol")])
        XCTAssertEqual(SafariSavePolicy.suggestedName(origin: "https://www.example.test"), "example.test")
    }

    func testPasswordRulesParsing() {
        let rules = SafariSavePolicy.rules("minlength: 12; maxlength: 20; required: upper; required: digit; allowed: lower, [-_]",
                                           minLength: 8, maxLength: 30)
        XCTAssertEqual(rules.minLength, 12)
        XCTAssertEqual(rules.maxLength, 20)
        XCTAssertEqual(rules.required, [.upper, .digit])
        XCTAssertEqual(rules.allowed, [.upper, .lower, .digit, .special])
        XCTAssertTrue(rules.limitedSpecial)
        XCTAssertTrue(SafariSavePolicy.rules(nil, minLength: 0, maxLength: nil).isEmpty)
    }

    // MARK: - Coordinator

    private final class CreateFixture: CreateVaultItemUseCase {
        var drafts: [DraftVaultItem] = []
        func execute(draft: DraftVaultItem) async throws -> VaultItem { drafts.append(draft); return VaultItem(draft) }
    }
    private final class EditFixture: EditVaultItemUseCase {
        var drafts: [DraftVaultItem] = []
        func execute(draft: DraftVaultItem) async throws -> VaultItem { drafts.append(draft); return VaultItem(draft) }
    }

    private func coordinator(items: [VaultItem] = [], load: (@MainActor () async throws -> [VaultItem])? = nil, mode: VaultAccessMode = .online, generation: @escaping @MainActor () -> UInt64 = { 1 },
                             defaults: UserDefaults = AppDefaults.ephemeral(), lifetime: Duration = .seconds(60),
                             fallback: Duration = .seconds(60), create: CreateFixture = CreateFixture(),
                             shared: UserDefaults? = nil) -> SafariSaveCoordinator {
        SafariSaveCoordinator(.init(items: load ?? { items }, currentGeneration: { generation() }, accessMode: { mode },
                                    create: create, edit: EditFixture(), verifyPassword: { _ in },
                                    defaults: defaults, activate: {}, pendingLifetime: lifetime, fallbackDelay: fallback,
                                    shared: shared))
    }

    func testReadOnlyVaultRefusesAndKeepsNothing() async throws {
        let saves = coordinator(mode: .offlineReadOnly)
        do { _ = try await saves.receive(try request(), generation: 1); XCTFail("saved while read-only") }
        catch { XCTAssertTrue(error is VaultAccessError) }
        XCTAssertNil(saves.presented)
    }

    func testSaveOpensSheetWithoutSaving() async throws {
        let create = CreateFixture()
        let saves = coordinator(create: create)
        let reply = try await saves.receive(try request(), generation: 1)
        XCTAssertEqual(reply["status"] as? String, "ok")
        XCTAssertNil(reply["password"])
        XCTAssertEqual(saves.presented?.password, "pw")
        XCTAssertEqual(saves.presented?.generated, false)
        XCTAssertTrue(create.drafts.isEmpty, "nothing is saved without the sheet")
    }

    func testStaleGenerationOpensNothing() async throws {
        let saves = coordinator(generation: { 2 })
        do { _ = try await saves.receive(try request(), generation: 1); XCTFail("stale generation accepted") } catch { XCTAssertTrue(error is SafariFillError) }
        XCTAssertNil(saves.presented)
    }

    func testGeneratedTokenIsSingleUseAndOriginBound() async throws {
        let saves = coordinator()
        let generated = try await saves.receive(try request(["action": "generate", "username": NSNull(), "password": NSNull()]), generation: 1)
        let password = try XCTUnwrap(generated["password"] as? String)
        let token = try XCTUnwrap(generated["saveToken"] as? String)
        do {
            _ = try await saves.receive(try request(["origin": "https://evil.test", "topOrigin": "https://evil.test",
                                                     "password": NSNull(), "saveToken": token]), generation: 1)
            XCTFail("token used on another origin")
        } catch {
            XCTAssertTrue(error is SafariFillError)
        }
        XCTAssertNil(saves.presented)
        // The mismatched attempt consumed the token.
        do { _ = try await saves.receive(try request(["password": NSNull(), "saveToken": token]), generation: 1); XCTFail("token reused") } catch { XCTAssertTrue(error is SafariFillError) }

        let second = try await saves.receive(try request(["action": "generate", "username": NSNull(), "password": NSNull()]), generation: 1)
        let secondToken = try XCTUnwrap(second["saveToken"] as? String)
        _ = try await saves.receive(try request(["password": NSNull(), "saveToken": secondToken]), generation: 1)
        XCTAssertEqual(saves.presented?.generated, true)
        XCTAssertNotEqual(saves.presented?.password, password)
        XCTAssertEqual(saves.presented?.password, second["password"] as? String)
    }

    func testGeneratedPasswordReachesSheetWhenPopupNeverAsks() async throws {
        let saves = coordinator(fallback: .milliseconds(30))
        let generated = try await saves.receive(try request(["action": "generate", "username": NSNull(), "password": NSNull()]), generation: 1)
        try await Task.sleep(for: .milliseconds(300))
        XCTAssertEqual(saves.presented?.password, generated["password"] as? String)
        XCTAssertEqual(saves.presented?.generated, true)
    }

    func testSheetExpiresAndLockDiscards() async throws {
        let expiring = coordinator(lifetime: .milliseconds(30))
        _ = try await expiring.receive(try request(), generation: 1)
        let model = try XCTUnwrap(expiring.presented)
        try await Task.sleep(for: .milliseconds(300))
        XCTAssertNil(expiring.presented)
        XCTAssertEqual(model.password, "")

        let locking = coordinator(fallback: .milliseconds(30))
        _ = try await locking.receive(try request(), generation: 1)
        _ = try await locking.receive(try request(["action": "generate", "username": NSNull(), "password": NSNull()]), generation: 1)
        let open = try XCTUnwrap(locking.presented)
        NotificationCenter.default.post(name: .vaultDidLock, object: nil)
        XCTAssertNil(locking.presented)
        XCTAssertEqual(open.password, "")
        try await Task.sleep(for: .milliseconds(300))
        XCTAssertNil(locking.presented, "the pending generated password was discarded too")
    }

    private final class FlakyItems {
        var failures: Int
        init(failures: Int) { self.failures = failures }
        struct Unavailable: Error {}
        func load() throws -> [VaultItem] {
            if failures > 0 { failures -= 1; throw Unavailable() }
            return []
        }
    }
    private let generate: [String: Any] = ["action": "generate", "username": NSNull(), "password": NSNull()]

    func testGeneratedPasswordSurvivesAFailedPresentation() async throws {
        let flaky = FlakyItems(failures: 1)
        let saves = coordinator(load: { try flaky.load() })
        let generated = try await saves.receive(try request(generate), generation: 1)
        let token = try XCTUnwrap(generated["saveToken"] as? String)
        do { _ = try await saves.receive(try request(["password": NSNull(), "saveToken": token]), generation: 1); XCTFail("vault failure hidden") }
        catch { XCTAssertTrue(error is FlakyItems.Unavailable) }
        XCTAssertNil(saves.presented)
        // The site may already have the password: the same token still opens the sheet.
        _ = try await saves.receive(try request(["password": NSNull(), "saveToken": token]), generation: 1)
        XCTAssertEqual(saves.presented?.password, generated["password"] as? String)
    }

    func testFallbackRetriesUntilTheSheetOpens() async throws {
        let flaky = FlakyItems(failures: 2)
        let saves = coordinator(load: { try flaky.load() }, fallback: .milliseconds(20))
        let generated = try await saves.receive(try request(generate), generation: 1)
        try await Task.sleep(for: .milliseconds(400))
        XCTAssertEqual(flaky.failures, 0)
        XCTAssertEqual(saves.presented?.password, generated["password"] as? String)
    }

    func testLockWhileLoadingShowsNothing() async throws {
        let saves = coordinator(load: {
            NotificationCenter.default.post(name: .vaultDidLock, object: nil)
            return []
        })
        do { _ = try await saves.receive(try request(), generation: 1); XCTFail("sheet after lock") }
        catch { XCTAssertTrue(error is SafariFillError) }
        XCTAssertNil(saves.presented)
    }

    func testNewRequestsQueueBehindAnOpenSheet() async throws {
        let saves = coordinator()
        _ = try await saves.receive(try request(["password": "first"]), generation: 1)
        let first = try XCTUnwrap(saves.presented)
        let generated = try await saves.receive(try request(generate), generation: 1)
        _ = try await saves.receive(try request(["password": NSNull(), "saveToken": try XCTUnwrap(generated["saveToken"] as? String)]), generation: 1)
        XCTAssertTrue(saves.presented === first, "an open sheet is never replaced")
        XCTAssertEqual(first.password, "first")
        XCTAssertEqual(saves.waitingCount, 1)
        first.cancel()
        XCTAssertEqual(saves.presented?.password, generated["password"] as? String)
        XCTAssertEqual(saves.presented?.generated, true)
        XCTAssertEqual(saves.waitingCount, 0)
        // Bounded: one open and maxWaiting queued, then "busy".
        for n in 0..<SafariSaveCoordinator.maxWaiting { _ = try await saves.receive(try request(["password": "p\(n)"]), generation: 1) }
        do { _ = try await saves.receive(try request(["password": "more"]), generation: 1); XCTFail("unbounded queue") }
        catch { XCTAssertEqual(SafariSaveReply.status(for: error), "busy") }
        saves.discardAll()
        XCTAssertNil(saves.presented)
        XCTAssertEqual(saves.waitingCount, 0)
    }

    func testGeneratorFollowsSettingsAndPageRules() throws {
        let defaults = AppDefaults.ephemeral()
        var config = PasswordGeneratorConfig()
        config.mode = .passphrase
        config.separator = "~"
        config.wordCount = 4
        config.save(to: defaults)
        let saves = coordinator(defaults: defaults)
        XCTAssertTrue(try saves.generatePassword(rules: .init()).contains("~"), "no page rules: the user's passphrase")
        let digits = try saves.generatePassword(rules: SafariSavePolicy.rules("allowed: digit", minLength: nil, maxLength: 6))
        XCTAssertEqual(digits.count, 6)
        XCTAssertTrue(digits.allSatisfy(\.isNumber))
        let long = try saves.generatePassword(rules: .init(minLength: 40))
        XCTAssertGreaterThanOrEqual(long.count, 40)
        XCTAssertThrowsError(try saves.generatePassword(rules: .init(minLength: 200)))
        XCTAssertThrowsError(try saves.generatePassword(rules: .init(maxLength: 3)))
    }

    // MARK: - Sheet

    private func sheet(candidates: [VaultItem] = [], create: CreateFixture = CreateFixture(), edit: EditFixture = EditFixture(),
                       writable: Bool = true, current: Bool = true,
                       verify: @escaping @MainActor (Data) async throws -> Void = { _ in }) -> SafariSaveLoginViewModel {
        SafariSaveLoginViewModel(origin: origin, username: "ann", password: "n3w", generated: false, candidates: candidates,
                                 create: create, edit: edit, verifyPassword: verify,
                                 isWritable: { writable }, isCurrent: { current }, copy: { _ in })
    }

    func testNewLoginBindsTabOrigin() async throws {
        let create = CreateFixture()
        let model = sheet(create: create)
        var finished = false
        model.onFinish = { finished = true }
        XCTAssertEqual(model.target, .new)
        XCTAssertEqual(model.name, "example.test")
        await model.save()
        let draft = try XCTUnwrap(create.drafts.first)
        guard case .login(let login) = draft.content else { return XCTFail("not a login") }
        XCTAssertEqual(login.username, "ann")
        XCTAssertEqual(login.password, "n3w")
        XCTAssertEqual(login.uris.map(\.uri), [origin])
        XCTAssertTrue(finished)
        XCTAssertEqual(model.password, "")
    }

    func testUpdateChangesOnlyWhatDiffers() async throws {
        let edit = EditFixture()
        let model = sheet(candidates: [login("item", username: "ANN", password: "old")], edit: edit)
        XCTAssertEqual(model.target, .update("item"))
        model.username = "ANN"
        XCTAssertEqual(model.changes, [.password])
        await model.save()
        guard case .login(let login) = try XCTUnwrap(edit.drafts.first).content else { return XCTFail("not a login") }
        XCTAssertEqual(login.username, "ANN")
        XCTAssertEqual(login.password, "n3w")
    }

    func testRepromptNeedsMasterPassword() async throws {
        let edit = EditFixture()
        var received: Data?
        let model = sheet(candidates: [login("item", username: "ann", password: "old", reprompt: 1)], edit: edit) { received = $0 }
        XCTAssertTrue(model.needsMasterPassword)
        XCTAssertFalse(model.canSave)
        model.masterPassword = "master"
        await model.save()
        XCTAssertEqual(received, Data("master".utf8))
        XCTAssertEqual(edit.drafts.count, 1)

        struct Wrong: Error {}
        let refused = EditFixture()
        let denied = sheet(candidates: [login("item", username: "ann", password: "old", reprompt: 1)], edit: refused) { _ in throw Wrong() }
        denied.masterPassword = "guess"
        await denied.save()
        XCTAssertTrue(refused.drafts.isEmpty)
        XCTAssertNotNil(denied.error)
        XCTAssertEqual(denied.masterPassword, "")
    }

    func testReadOnlyOrStaleSheetSavesNothing() async {
        let create = CreateFixture()
        let readOnly = sheet(create: create, writable: false)
        await readOnly.save()
        XCTAssertNotNil(readOnly.error)
        let stale = sheet(create: create, current: false)
        await stale.save()
        XCTAssertEqual(stale.password, "")
        XCTAssertFalse(stale.canSave)
        XCTAssertTrue(create.drafts.isEmpty)
    }

    func testCancelDropsCredentials() {
        let model = sheet()
        model.masterPassword = "m"
        model.cancel()
        XCTAssertEqual(model.password, "")
        XCTAssertEqual(model.masterPassword, "")
        XCTAssertFalse(model.canSave)
    }

    // MARK: - Update existing login

    func testSameUserNewPasswordOffersAnUpdate() {
        let items = [login("a", username: "Ann@Example.com", password: "old"), login("b", username: "bob", password: "x")]
        XCTAssertEqual(SafariSavePolicy.decision(items, username: " ann@example.com ", password: "new"), .update(itemID: "a"))
    }

    func testSameUserSamePasswordChangesNothing() {
        let items = [login("a", username: "ann", password: "same")]
        XCTAssertEqual(SafariSavePolicy.decision(items, username: "ann", password: "same"), .unchanged(itemID: "a"))
    }

    func testAnotherOrNoUserNameSavesNew() {
        let items = [login("a", username: "ann", password: "old")]
        XCTAssertEqual(SafariSavePolicy.decision(items, username: "carol", password: "new"), .saveNew)
        XCTAssertEqual(SafariSavePolicy.decision(items, username: "  ", password: "new"), .saveNew)
        XCTAssertEqual(SafariSavePolicy.decision([], username: "ann", password: "new"), .saveNew)
    }

    func testALoginTheUserMayNotEditIsNeverUpdated() {
        let readOnly = login("shared", username: "ann", password: "old")
        let own = login("own", username: "ann", password: "old")
        XCTAssertEqual(SafariSavePolicy.decision([readOnly], username: "ann", password: "new", canEdit: { $0.id != "shared" }), .saveNew)
        XCTAssertEqual(SafariSavePolicy.decision([readOnly, own], username: "ann", password: "new", canEdit: { $0.id != "shared" }),
                       .update(itemID: "own"))
    }

    func testTheSheetProposesTheUpdateItDecided() {
        let model = sheet(candidates: [login("a", username: "ann", password: "old")])
        XCTAssertEqual(model.target, .update("a"))
        XCTAssertEqual(model.changes, [.password], "The old password goes to history through the edit")
    }

    // MARK: - Automatic prompts (a form the user submitted)

    func testACapturedSubmissionPromptsOnceAndOffersNever() async throws {
        let shared = AppDefaults.ephemeral()
        let saves = coordinator(shared: shared)
        let first = try await saves.receive(try request(["capture": true]), generation: 1)
        XCTAssertEqual(first["status"] as? String, "ok")
        let model = try XCTUnwrap(saves.presented)
        XCTAssertTrue(model.offersNever)
        let again = try await saves.receive(try request(["capture": true]), generation: 1)
        XCTAssertEqual(again["status"] as? String, "duplicate", "The same submission prompts once")
        XCTAssertEqual(saves.waitingCount, 0)
        model.neverForThisSite()
        XCTAssertNil(saves.presented)
        XCTAssertTrue(SafariSaveNeverList.contains("example.test", in: shared))
        let never = try await saves.receive(try request(["capture": true, "password": "other"]), generation: 1)
        XCTAssertEqual(never["status"] as? String, "never")
        XCTAssertNil(saves.presented)
        // The user's own Save Login still works there, without the "never" option.
        _ = try await saves.receive(try request(["password": "other"]), generation: 1)
        XCTAssertEqual(saves.presented?.offersNever, false)
    }

    func testACapturedLoginThatIsAlreadySavedDoesNotPrompt() async throws {
        let saves = coordinator(items: [login("a", username: "ann", password: "pw")], shared: AppDefaults.ephemeral())
        let reply = try await saves.receive(try request(["capture": true]), generation: 1)
        XCTAssertEqual(reply["status"] as? String, "unchanged")
        XCTAssertNil(saves.presented)
        // A changed password does: as an update.
        let changed = try await saves.receive(try request(["capture": true, "password": "new"]), generation: 1)
        XCTAssertEqual(changed["status"] as? String, "ok")
        XCTAssertEqual(saves.presented?.target, .update("a"))
    }

    func testLockDropsWhatWasOfferedSoItMayPromptAgain() async throws {
        let saves = coordinator(shared: AppDefaults.ephemeral())
        _ = try await saves.receive(try request(["capture": true]), generation: 1)
        saves.discardAll()
        XCTAssertNil(saves.presented)
        let again = try await saves.receive(try request(["capture": true]), generation: 1)
        XCTAssertEqual(again["status"] as? String, "ok")
    }

    // MARK: - Waiting automatic prompts (red-team P2)

    func testNeverForThisSiteSuppressesWaitingPromptsForThatSite() async throws {
        let shared = AppDefaults.ephemeral()
        let saves = coordinator(shared: shared)
        _ = try await saves.receive(try request(["capture": true]), generation: 1)
        _ = try await saves.receive(try request(["capture": true, "username": "bob", "password": "other"]), generation: 1)
        XCTAssertEqual(saves.waitingCount, 1)
        try XCTUnwrap(saves.presented).neverForThisSite()
        XCTAssertNil(saves.presented, "The second prompt for that site never appears")
        XCTAssertEqual(saves.waitingCount, 0)
    }

    func testTheUsersOwnSaveStillAppearsAfterNever() async throws {
        let shared = AppDefaults.ephemeral()
        let saves = coordinator(shared: shared)
        _ = try await saves.receive(try request(["capture": true]), generation: 1)
        _ = try await saves.receive(try request(["username": "bob", "password": "other"]), generation: 1)
        try XCTUnwrap(saves.presented).neverForThisSite()
        XCTAssertEqual(saves.presented?.username, "bob", "Save Login was the user's own choice")
    }

    func testANewerSubmissionOfTheSameLoginReplacesTheWaitingOne() async throws {
        let saves = coordinator(shared: AppDefaults.ephemeral())
        _ = try await saves.receive(try request(["username": "zed", "password": "manual"]), generation: 1)
        _ = try await saves.receive(try request(["capture": true, "password": "first"]), generation: 1)
        _ = try await saves.receive(try request(["capture": true, "password": "second"]), generation: 1)
        XCTAssertEqual(saves.waitingCount, 1, "One prompt per login")
        try XCTUnwrap(saves.presented).cancel()
        XCTAssertEqual(saves.presented?.password, "second", "The latest submission")
    }
}
