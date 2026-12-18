import SwiftUI
import Combine
import XCTest
@testable import VaultPass

/// Test double: deterministic use case driven by a seed -> result table.
private final class StubGenerateTOTPCode: GenerateTOTPCodeUseCase, @unchecked Sendable {
    var callCount = 0
    var failingSeeds: Set<String> = []

    func execute(seed: String, at date: Date) async throws -> TOTPCode {
        callCount += 1
        if failingSeeds.contains(seed) { throw TOTPError.invalidSecret }
        let period = 30
        let t = Int(date.timeIntervalSince1970)
        // Digits encode the current period counter so tests can see rotation.
        let counter = t / period
        return TOTPCode(digits: String(format: "%06d", counter % 1_000_000),
                        period: period,
                        secondsRemaining: period - (t % period))
    }
}

/// Mutable clock shared with the view model under test.
@MainActor
private final class TestClock {
    var now = Date(timeIntervalSince1970: 3_000) // counter 100, 0 s into the period
}

@MainActor
final class TOTPCodesViewModelTests: XCTestCase {

    private var clock = TestClock()
    private var useCase: StubGenerateTOTPCode!
    private var sut: TOTPCodesViewModel!

    override func setUp() {
        super.setUp()
        clock = TestClock()
        useCase = StubGenerateTOTPCode()
        let box = clock
        sut = TOTPCodesViewModel(generate: useCase, now: { box.now })
    }

    override func tearDown() {
        sut.stop()
        super.tearDown()
    }

    private func login(id: String, totp: String?) -> VaultItem {
        VaultItem(
            id: id, name: id, isFavorite: false, isDeleted: false,
            creationDate: Date(), revisionDate: Date(),
            content: .login(LoginContent(username: nil, password: nil, uris: [], totp: totp, notes: nil, customFields: []))
        )
    }

    func testPeriodChangesWhileGeneratingDoesNotLeaveExpiredDigitsOnScreen() async {
        let generator = useCase!
        sut = TOTPCodesViewModel(generate: generator, now: {
            Date(timeIntervalSince1970: generator.callCount == 0 ? 3029 : 3030)
        })
        await sut.refreshNow(items: [login(id: "a", totp: "good")])
        let copied = await sut.currentCopyValue(for: "a")
        XCTAssertEqual(copied, "000101")
        XCTAssertEqual(sut.states["a"], .code(TOTPCode(digits: "000101", period: 30, secondsRemaining: 30)))
        XCTAssertEqual(generator.callCount, 2)
    }

    func testCancelledRefreshSkipsRemainingWork() async {
        let items = (0..<100).map { login(id: String($0), totp: "seed") }
        let task = Task { @MainActor in await sut.refreshNow(items: items) }
        task.cancel()
        await task.value
        XCTAssertEqual(useCase.callCount, 0)
        XCTAssertTrue(sut.states.isEmpty)
    }

    func test_refresh_publishesCodeForUsableAndUnavailableForUnusable() async {
        useCase.failingSeeds = ["bad"]
        await sut.refreshNow(items: [login(id: "a", totp: "good"), login(id: "b", totp: "bad")])
        XCTAssertEqual(sut.states["a"], .code(TOTPCode(digits: "000100", period: 30, secondsRemaining: 30)))
        XCTAssertEqual(sut.states["b"], .unavailable)
    }

    func test_refreshWithinStep_reusesCodeWithoutRepublishingCountdown() async {
        let items = [login(id: "a", totp: "good")]
        await sut.refreshNow(items: items)
        clock.now = Date(timeIntervalSince1970: 3_001)
        await sut.refreshNow(items: items)
        XCTAssertEqual(useCase.callCount, 1)
        XCTAssertEqual(sut.states["a"], .code(TOTPCode(digits: "000100", period: 30, secondsRemaining: 30)))
    }

    func testCountdownDoesNotPublishWholeList() async {
        var emissions = 0
        let observation = sut.$states.dropFirst().sink { _ in emissions += 1 }
        defer { observation.cancel() }
        let items = [login(id: "a", totp: "good")]
        await sut.refreshNow(items: items)
        clock.now = Date(timeIntervalSince1970: 3_001)
        await sut.refreshNow(items: items)
        XCTAssertEqual(emissions, 1)
        clock.now = Date(timeIntervalSince1970: 3_030)
        await sut.refreshNow(items: items)
        XCTAssertEqual(emissions, 2)
    }

    func test_seedChangeWithinStep_regeneratesCode() async {
        await sut.refreshNow(items: [login(id: "a", totp: "first")])
        await sut.refreshNow(items: [login(id: "a", totp: "second")])
        XCTAssertEqual(useCase.callCount, 2)
    }

    func test_lockClearsCodesWithoutViewLifecycleCallback() async {
        await sut.refreshNow(items: [login(id: "a", totp: "good")])
        NotificationCenter.default.post(name: .vaultDidLock, object: nil)
        for _ in 0..<20 { await Task.yield() }
        XCTAssertTrue(sut.states.isEmpty)
    }

    func test_refresh_skipsItemsWithoutSeed() async {
        await sut.refreshNow(items: [login(id: "a", totp: nil), login(id: "b", totp: "  ")])
        XCTAssertNil(sut.states["a"])
        XCTAssertNil(sut.states["b"])
    }

    func test_refresh_atPeriodBoundary_publishesNewCode() async {
        let items = [login(id: "a", totp: "good")]
        clock.now = Date(timeIntervalSince1970: 3_029) // last second of counter 100
        await sut.refreshNow(items: items)
        XCTAssertEqual(sut.states["a"], .code(TOTPCode(digits: "000100", period: 30, secondsRemaining: 1)))
        clock.now = Date(timeIntervalSince1970: 3_030) // boundary -> counter 101
        await sut.refreshNow(items: items)
        XCTAssertEqual(sut.states["a"], .code(TOTPCode(digits: "000101", period: 30, secondsRemaining: 30)))
    }

    func test_stop_clearsStates_andHaltsUseCaseCalls() async {
        await sut.refreshNow(items: [login(id: "a", totp: "good")])
        XCTAssertFalse(sut.states.isEmpty)
        sut.stop()
        XCTAssertTrue(sut.states.isEmpty)
        let calls = useCase.callCount
        await sut.refreshNow(items: [login(id: "a", totp: "good")]) // ignored while stopped
        XCTAssertEqual(useCase.callCount, calls)
        XCTAssertTrue(sut.states.isEmpty)
    }

    func test_startAfterStop_showsCurrentNotStaleCodes() async {
        let items = [login(id: "a", totp: "good")]
        sut.start(items: items)
        await sut.waitForFirstPass()
        XCTAssertEqual(sut.states["a"], .code(TOTPCode(digits: "000100", period: 30, secondsRemaining: 30)))
        sut.stop()
        clock.now = Date(timeIntervalSince1970: 3_095) // counter 103
        sut.start(items: items)
        await sut.waitForFirstPass()
        XCTAssertEqual(sut.states["a"], .code(TOTPCode(digits: "000103", period: 30, secondsRemaining: 25)))
    }

    func test_visibleAfterStop_reloadsSameStep() async {
        let items = [login(id: "a", totp: "good")]
        sut.start(items: items)
        await sut.waitForFirstPass()
        sut.setVisible(false, items: items)
        XCTAssertTrue(sut.states.isEmpty)
        sut.setVisible(true, items: items)
        await sut.waitForFirstPass()
        XCTAssertNotNil(sut.states["a"])
        XCTAssertEqual(useCase.callCount, 2, "Stop must clear the seed/code cache")
    }

    func test_startStopStart_sameItemReloads() async {
        let items = [login(id: "a", totp: "good")]
        sut.start(items: items)
        await sut.waitForFirstPass()
        sut.stop()
        sut.start(items: items)
        await sut.waitForFirstPass()
        XCTAssertNotNil(sut.states["a"])
    }

    func test_copyValue_returnsCodeWithoutSpaces_orNil() async {
        useCase.failingSeeds = ["bad"]
        await sut.refreshNow(items: [login(id: "a", totp: "good"), login(id: "b", totp: "bad")])
        let usable = await sut.currentCopyValue(for: "a")
        let unusable = await sut.currentCopyValue(for: "b")
        let missing = await sut.currentCopyValue(for: "missing")
        XCTAssertEqual(usable, "000100")
        XCTAssertNil(unusable)
        XCTAssertNil(missing)
        XCTAssertEqual(useCase.callCount, 2, "a code that is still valid is not generated again")
    }

    /// The screen still shows the old code right after the period changes or the Mac wakes.
    func test_copyAfterThePeriodChanged_generatesTheCurrentCode() async {
        await sut.refreshNow(items: [login(id: "a", totp: "good")])
        for (time, expected) in [(3_030.0, "000101"), (3_600.0, "000120")] {
            clock.now = Date(timeIntervalSince1970: time)
            let value = await sut.currentCopyValue(for: "a")
            XCTAssertEqual(value, expected)
            guard case .code(let shown)? = sut.states["a"] else { return XCTFail("no code shown") }
            XCTAssertEqual(shown.digits, expected, "the copied code is also the one shown")
        }
    }

    func test_copyWhenTheCodeCannotBeGenerated_copiesNothingAndShowsUnavailable() async {
        await sut.refreshNow(items: [login(id: "a", totp: "good")])
        useCase.failingSeeds = ["good"]
        clock.now = Date(timeIntervalSince1970: 3_030)
        let value = await sut.currentCopyValue(for: "a")
        XCTAssertNil(value)
        XCTAssertEqual(sut.states["a"], .unavailable)
    }

    func test_copyAfterStop_copiesNothing() async {
        await sut.refreshNow(items: [login(id: "a", totp: "good")])
        sut.stop()
        let value = await sut.currentCopyValue(for: "a")
        XCTAssertNil(value)
    }

    /// Plan goal (T050): one refresh pass for 100 seeds takes under 50 ms, using the real
    /// use case and CryptoKit HMAC rather than the stub.
    func test_refreshPass_for100Seeds_isUnder50ms() async {
        let real = GenerateTOTPCodeUseCaseImpl(crypto: VaultPassCryptoServiceImpl())
        let box = clock
        let tracker = TOTPCodesViewModel(generate: real, now: { box.now })
        let seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        let items = (0..<100).map { login(id: "item-\($0)", totp: seed) }

        await tracker.refreshNow(items: items) // warm up
        let start = ContinuousClock.now
        await tracker.refreshNow(items: items)
        let elapsed = ContinuousClock.now - start

        XCTAssertEqual(tracker.states.count, 100)
        XCTAssertLessThan(elapsed, .milliseconds(50), "One pass took \(elapsed)")
        tracker.stop()
    }
}

@MainActor
final class CodeRowLayoutTests: XCTestCase {
    func testLoadingAndReadyRowsHaveEqualHeight() {
        func height(_ view: some View) -> CGFloat {
            NSHostingView(rootView: view.frame(width: 320)).fittingSize.height
        }
        for size in [DynamicTypeSize.large, .accessibility2] {
            let loading = height(CodeRowSkeleton().dynamicTypeSize(size))
            XCTAssertGreaterThan(loading, 0)
            for digits in ["123456", "12345678"] {
                let code = TOTPCode(digits: digits, period: 30, secondsRemaining: 15)
                let row = TOTPCodeRowView(itemId: "fixture", name: "Test", state: .code(code),
                                          currentCopyValue: { nil }, onCopy: { _ in })
                XCTAssertEqual(loading, height(row.dynamicTypeSize(size)), accuracy: 0.5)
            }
        }
    }
}
