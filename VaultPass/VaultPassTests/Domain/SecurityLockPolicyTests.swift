import XCTest
@testable import VaultPass

/// Settings > Security: "Require master password", lock triggers and window-close locking.
final class SecurityLockPolicyTests: XCTestCase {
    private let now = Date(timeIntervalSince1970: 2_000_000_000)
    private let day: TimeInterval = 86_400

    // MARK: - Require master password

    func testEveryUnlockAlwaysRequiresThePassword() {
        XCTAssertTrue(AppVisibilityPolicy.requiresMasterPassword(lastPasswordUnlock: now, intervalDays: 0, now: now))
    }

    func testNeverDoesNotRequireThePassword() {
        XCTAssertFalse(AppVisibilityPolicy.requiresMasterPassword(lastPasswordUnlock: nil, intervalDays: -1, now: now))
    }

    func testWithinTheIntervalTouchIDStaysAvailable() {
        let last = now.addingTimeInterval(-13 * day)
        XCTAssertFalse(AppVisibilityPolicy.requiresMasterPassword(lastPasswordUnlock: last, intervalDays: 14, now: now))
    }

    func testAfterTheIntervalThePasswordIsRequired() {
        let last = now.addingTimeInterval(-14 * day)
        XCTAssertTrue(AppVisibilityPolicy.requiresMasterPassword(lastPasswordUnlock: last, intervalDays: 14, now: now))
    }

    /// Fail closed: no record, or a record from the future (clock set back).
    func testUnknownOrFutureUnlockTimeRequiresThePassword() {
        XCTAssertTrue(AppVisibilityPolicy.requiresMasterPassword(lastPasswordUnlock: nil, intervalDays: 30, now: now))
        XCTAssertTrue(AppVisibilityPolicy.requiresMasterPassword(lastPasswordUnlock: now.addingTimeInterval(60),
                                                                 intervalDays: 30, now: now))
    }

    func testDefaultIntervalIsFourteenDays() {
        XCTAssertEqual(AppSettings().reauthIntervalDays, 14)
    }

    func testAnotherMacMayOnlyShortenTheInterval() {
        XCTAssertEqual(AppVisibilityPolicy.stricterReauthInterval(local: 14, remote: 1), 1)
        XCTAssertEqual(AppVisibilityPolicy.stricterReauthInterval(local: 1, remote: 30), 1)
        XCTAssertEqual(AppVisibilityPolicy.stricterReauthInterval(local: 7, remote: -1), 7, "Never is the longest")
        XCTAssertEqual(AppVisibilityPolicy.stricterReauthInterval(local: -1, remote: 0), 0)
    }

    // MARK: - Settings payloads

    func testOlderPayloadsGetTheDefaults() throws {
        let settings = try JSONDecoder().decode(AppSettings.self, from: Data(#"{"schemaVersion":2,"lockTimeout":900}"#.utf8))
        XCTAssertEqual(settings.reauthIntervalDays, 14)
        XCTAssertEqual(settings.lockTriggers, LockTriggers())
    }

    func testUnknownIntervalFallsBackToTheDefault() throws {
        let settings = try JSONDecoder().decode(AppSettings.self, from: Data(#"{"schemaVersion":2,"reauthIntervalDays":3}"#.utf8))
        XCTAssertEqual(settings.reauthIntervalDays, 14)
    }

    func testValidationRejectsAnIntervalOutsideTheOptions() {
        var settings = AppSettings()
        settings.reauthIntervalDays = 3
        XCTAssertThrowsError(try settings.validate())
    }

    func testSettingsRoundTripTheNewChoices() throws {
        var settings = AppSettings()
        settings.reauthIntervalDays = 0
        settings.lockOnScreensaver = false
        settings.lockWhenWindowClosed = true
        let decoded = try JSONDecoder().decode(AppSettings.self, from: JSONEncoder().encode(settings))
        XCTAssertEqual(decoded, settings)
    }

    // MARK: - Lock triggers

    func testDefaultsLockOnEverySystemEventButNotOnWindowClose() {
        let triggers = LockTriggers()
        for event: SystemLockEvent in [.sleep, .screenLock, .screensaver, .userSwitch] {
            XCTAssertTrue(triggers.shouldLock(on: event), "\(event)")
        }
        XCTAssertFalse(triggers.windowClosed)
    }

    func testATurnedOffTriggerDoesNotLock() {
        var triggers = LockTriggers()
        triggers.screensaver = false
        XCTAssertFalse(triggers.shouldLock(on: .screensaver))
        XCTAssertTrue(triggers.shouldLock(on: .screenLock))
    }

    func testAnotherMacMayOnlyTurnTriggersOn() {
        XCTAssertTrue(AppVisibilityPolicy.stricterLockTrigger(local: false, remote: true))
        XCTAssertTrue(AppVisibilityPolicy.stricterLockTrigger(local: true, remote: false))
    }

    func testWindowCloseLocksOnlyForTheLastMainWindow() {
        XCTAssertTrue(AppVisibilityPolicy.shouldLockOnWindowClose(enabled: true, closingIsMain: true, otherMainWindows: 0))
        XCTAssertFalse(AppVisibilityPolicy.shouldLockOnWindowClose(enabled: true, closingIsMain: true, otherMainWindows: 1))
        XCTAssertFalse(AppVisibilityPolicy.shouldLockOnWindowClose(enabled: true, closingIsMain: false, otherMainWindows: 0),
                       "closing Settings does not lock")
        XCTAssertFalse(AppVisibilityPolicy.shouldLockOnWindowClose(enabled: false, closingIsMain: true, otherMainWindows: 0))
    }
}
