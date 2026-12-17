import Foundation
import XCTest
@testable import VaultPass

/// Suspends callers until opened; lets a test hold work "in flight" across a lock.
private actor Gate {
    private var isOpen = false
    private var waiters: [CheckedContinuation<Void, Never>] = []

    func wait() async {
        if isOpen { return }
        await withCheckedContinuation { waiters.append($0) }
    }

    func open() {
        isOpen = true
        waiters.forEach { $0.resume() }
        waiters.removeAll()
    }
}

/// Mutable vault contents for a test, readable from the concurrent pool.
private final class VaultBox: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: [VaultItem]
    private var failure: Error?
    init(_ items: [VaultItem]) { stored = items }
    var items: [VaultItem] {
        get { lock.withLock { stored } }
        set { lock.withLock { stored = newValue } }
    }
    func fail(with error: Error?) { lock.withLock { failure = error } }
    func read() throws -> [VaultItem] {
        try lock.withLock {
            if let failure { throw failure }
            return stored
        }
    }
}

private final class StubBreachCheck: CheckBreachedPasswordsUseCase, @unchecked Sendable {
    let breached: Set<String>
    let gate: Gate?
    let error: BreachCheckError?
    private let lock = NSLock()
    private var received: [String] = []

    init(breached: Set<String> = [], gate: Gate? = nil, error: BreachCheckError? = nil) {
        self.breached = breached
        self.gate = gate
        self.error = error
    }

    var receivedItemIDs: [String] { lock.withLock { received } }

    func execute(_ candidates: [BreachCandidate],
                 progress: @escaping @Sendable (BreachCheckProgress) -> Void) async throws -> BreachCheckResult {
        lock.withLock { received = candidates.map(\.itemID) }
        progress(BreachCheckProgress(completed: 0, total: 1))
        if let gate { await gate.wait() }
        if let error { throw error }
        return BreachCheckResult(breachedItemIDs: breached.intersection(candidates.map(\.itemID)),
                                 checkedPasswordCount: candidates.count)
    }
}

@MainActor
final class SecurityCheckViewModelTests: XCTestCase {
    private typealias F = SecurityCheckFixtures

    private var center: NotificationCenter!
    private var defaults: UserDefaults!

    override func setUp() async throws {
        center = NotificationCenter()
        defaults = AppDefaults.ephemeral()
    }

    private func makeModel(_ box: VaultBox, gate: Gate? = nil,
                           breach: (any CheckBreachedPasswordsUseCase)? = nil) -> SecurityCheckViewModel {
        let dependencies = SecurityCheckDependencies(
            items: {
                if let gate { await gate.wait() }
                return try box.read()
            },
            breachCheck: breach)
        return SecurityCheckViewModel(dependencies: dependencies, defaults: defaults,
                                      notificationCenter: center, now: { F.now })
    }

    private func sampleVault() -> VaultBox {
        VaultBox([
            F.login("a", password: "Sunflower2024!"),
            F.login("b", password: "Sunflower2024!"),
            F.login("c", password: F.strong, uris: ["http://example.com"]),
            F.card("card", month: "11", year: "2026"),
        ])
    }

    private func waitUntil(_ condition: () -> Bool, file: StaticString = #filePath, line: UInt = #line) async {
        for _ in 0..<200 where !condition() {
            try? await Task.sleep(for: .milliseconds(10))
        }
        XCTAssertTrue(condition(), "condition not met in time", file: file, line: line)
    }

    private func kinds(_ model: SecurityCheckViewModel) -> [SecurityIssueKind] { model.sections.map(\.kind) }

    // MARK: Analysis

    func testAnalysisPublishesSectionsWithoutSecrets() async {
        let model = makeModel(sampleVault())
        model.update(access: .online)
        await model.analysisTask?.value

        XCTAssertEqual(model.phase, .ready)
        XCTAssertEqual(kinds(model), [.reused, .weak, .insecureWebsite, .expired])
        XCTAssertEqual(model.summary?.attentionCount, 4)
        XCTAssertEqual(model.summary?.itemCount, 4)
        let published = String(describing: model.sections) + String(describing: model.summary)
        XCTAssertFalse(published.contains("Sunflower2024!"))
        XCTAssertFalse(published.contains(F.strong))
        XCTAssertFalse(published.contains("example.com"))
        XCTAssertEqual(model.breachPhase, .unavailable)
    }

    func testOfflineAccessStillAnalysesLocally() async {
        let model = makeModel(sampleVault())
        model.update(access: .offline)
        await model.analysisTask?.value
        XCTAssertEqual(model.access, .offline)
        XCTAssertEqual(model.phase, .ready)
        XCTAssertFalse(model.sections.isEmpty)
    }

    func testLockedProviderErrorShowsLockedState() async {
        let box = sampleVault()
        box.fail(with: VaultError.vaultLocked)
        let model = makeModel(box)
        model.update(access: .online)
        await model.analysisTask?.value
        XCTAssertEqual(model.phase, .locked)
        XCTAssertNil(model.summary)
    }

    func testProviderFailureIsSurfaced() async {
        let box = sampleVault()
        box.fail(with: URLError(.badServerResponse))
        let model = makeModel(box)
        model.update(access: .online)
        await model.analysisTask?.value
        guard case .failed = model.phase else { return XCTFail("expected failure, got \(model.phase)") }
    }

    // MARK: Lock races

    func testLockDuringAnalysisDiscardsTheResult() async {
        let gate = Gate()
        let model = makeModel(sampleVault(), gate: gate)
        model.update(access: .online)
        let inFlight = model.analysisTask
        XCTAssertEqual(model.phase, .analyzing)

        center.post(name: .vaultDidLock, object: nil)
        await waitUntil { model.phase == .locked }
        await gate.open()
        await inFlight?.value

        XCTAssertEqual(model.phase, .locked)
        XCTAssertTrue(model.sections.isEmpty)
        XCTAssertNil(model.summary)
    }

    func testLockedAccessDiscardsAnInFlightAnalysis() async {
        let gate = Gate()
        let model = makeModel(sampleVault(), gate: gate)
        model.update(access: .online)
        let inFlight = model.analysisTask
        model.update(access: .locked)
        await gate.open()
        await inFlight?.value
        XCTAssertEqual(model.phase, .locked)
        XCTAssertNil(model.summary)
    }

    func testLockDuringBreachCheckDiscardsTheResult() async {
        let gate = Gate()
        let breach = StubBreachCheck(breached: ["a"], gate: gate)
        let model = makeModel(sampleVault(), breach: breach)
        model.update(access: .online)
        await model.analysisTask?.value

        model.startBreachCheck()
        let inFlight = model.breachTask
        XCTAssertTrue(model.isBreachCheckRunning)
        center.post(name: .vaultDidLock, object: nil)
        await waitUntil { model.phase == .locked }
        await gate.open()
        await inFlight?.value

        XCTAssertEqual(model.breachPhase, .notChecked)
        XCTAssertTrue(model.sections.isEmpty)
        XCTAssertNil(model.summary)
    }

    func testUnlockRunsAFreshAnalysis() async {
        let model = makeModel(sampleVault())
        model.update(access: .online)
        await model.analysisTask?.value
        center.post(name: .vaultDidLock, object: nil)
        await waitUntil { model.phase == .locked }
        model.refresh()
        XCTAssertEqual(model.phase, .locked, "no analysis while the vault is locked")

        center.post(name: .vaultDidUnlock, object: nil)
        await waitUntil { model.analysisTask != nil }
        await model.analysisTask?.value
        XCTAssertEqual(model.phase, .ready)
    }

    // MARK: Breach check

    func testBreachCheckAddsBreachedSectionAndSkipsReprompt() async {
        let box = VaultBox([
            F.login("a", password: F.strong + "a"),
            F.login("guarded", password: F.strong + "g", reprompt: 1),
        ])
        let breach = StubBreachCheck(breached: ["a", "guarded"])
        let model = makeModel(box, breach: breach)
        model.update(access: .online)
        await model.analysisTask?.value
        XCTAssertEqual(model.breachPhase, .notChecked, "never starts on its own")
        XCTAssertTrue(breach.receivedItemIDs.isEmpty)

        model.startBreachCheck()
        await model.breachTask?.value

        XCTAssertEqual(breach.receivedItemIDs, ["a"])
        XCTAssertEqual(model.skippedProtectedCount, 1)
        XCTAssertEqual(model.sections.first?.kind, .breached)
        XCTAssertEqual(model.sections.first?.rows.map(\.itemID), ["a"])
        guard case .checked(_, let passwords) = model.breachPhase else { return XCTFail("\(model.breachPhase)") }
        XCTAssertEqual(passwords, 1)
    }

    func testBreachFindingIsDroppedAfterTheItemIsEdited() async {
        let box = VaultBox([F.login("a", password: F.strong)])
        let model = makeModel(box, breach: StubBreachCheck(breached: ["a"]))
        model.update(access: .online)
        await model.analysisTask?.value
        model.startBreachCheck()
        await model.breachTask?.value
        XCTAssertEqual(model.sections.map(\.kind), [.breached])

        box.items = [F.login("a", password: F.strong + "!", revision: F.now.addingTimeInterval(60))]
        model.refresh()
        await model.analysisTask?.value
        XCTAssertTrue(model.sections.isEmpty)
    }

    func testBreachFailureIsShownAndCanBeRetried() async {
        let model = makeModel(sampleVault(), breach: StubBreachCheck(error: .offline))
        model.update(access: .online)
        await model.analysisTask?.value
        model.startBreachCheck()
        await model.breachTask?.value
        XCTAssertEqual(model.breachPhase, .failed(BreachCheckError.offline.localizedDescription))
        XCTAssertFalse(model.isBreachCheckRunning)
    }

    func testCancelBreachCheckRestoresPreviousState() async {
        let gate = Gate()
        let model = makeModel(sampleVault(), breach: StubBreachCheck(gate: gate))
        model.update(access: .online)
        await model.analysisTask?.value
        model.startBreachCheck()
        let inFlight = model.breachTask
        model.cancelBreachCheck()
        XCTAssertEqual(model.breachPhase, .notChecked)
        await gate.open()
        await inFlight?.value
        XCTAssertEqual(model.breachPhase, .notChecked)
    }

    // MARK: Ignoring

    func testIgnoringAnItemPersistsByIDAndCanBeUndone() async throws {
        let model = makeModel(sampleVault())
        model.update(access: .online)
        await model.analysisTask?.value
        let weak = try XCTUnwrap(model.sections.first { $0.kind == .weak }?.rows.first)

        model.ignore(weak.issue)
        XCTAssertEqual(model.sections.first { $0.kind == .weak }?.rows.count, 1)
        XCTAssertEqual(model.ignoredRows.map(\.id), [weak.id])
        XCTAssertEqual(defaults.stringArray(forKey: SecurityCheckDismissals.itemsKey), [weak.issue.id])

        let reopened = makeModel(sampleVault())
        reopened.update(access: .online)
        await reopened.analysisTask?.value
        XCTAssertEqual(reopened.ignoredRows.map(\.id), [weak.id])

        reopened.restore(weak.issue)
        XCTAssertTrue(reopened.ignoredRows.isEmpty)
        XCTAssertEqual(defaults.stringArray(forKey: SecurityCheckDismissals.itemsKey), [])
    }

    func testIgnoringACategoryHidesItsSection() async {
        let model = makeModel(sampleVault())
        model.update(access: .online)
        await model.analysisTask?.value

        model.ignore(.insecureWebsite)
        XCTAssertFalse(kinds(model).contains(.insecureWebsite))
        XCTAssertEqual(model.ignoredCategories, [.init(kind: .insecureWebsite, count: 1)])
        XCTAssertEqual(defaults.stringArray(forKey: SecurityCheckDismissals.categoriesKey), ["insecureWebsite"])

        model.restoreAllIgnored()
        XCTAssertTrue(kinds(model).contains(.insecureWebsite))
        XCTAssertTrue(model.ignoredCategories.isEmpty)
    }

    func testClearForgetsEverythingButIgnoreChoices() async {
        let model = makeModel(sampleVault())
        model.update(access: .online)
        await model.analysisTask?.value
        model.ignore(.expired)
        model.clear()
        XCTAssertNil(model.summary)
        XCTAssertTrue(model.sections.isEmpty)
        XCTAssertTrue(model.dismissals.isIgnored(.expired))
    }

    // MARK: Text

    func testDetailText() {
        XCTAssertEqual(SecurityCheckViewModel.detail(for: SecurityIssue(itemID: "x", kind: .reused, detail: .reused(group: 1, size: 2))),
                       "Same password as 1 other item")
        XCTAssertEqual(SecurityCheckViewModel.detail(for: SecurityIssue(itemID: "x", kind: .insecureWebsite, detail: .insecureWebsites(count: 3))),
                       "3 websites use http://")
        XCTAssertEqual(SecurityCheckViewModel.detail(for: SecurityIssue(itemID: "x", kind: .weak, detail: .none)),
                       "Could be guessed quickly")
    }
}
