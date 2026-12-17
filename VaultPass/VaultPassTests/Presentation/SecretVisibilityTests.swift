import XCTest
@testable import VaultPass

final class SecretVisibilityTests: XCTestCase {
    func testSecretsStartMaskedByDefault() {
        XCTAssertFalse(SecretVisibility.initiallyRevealed(visibleByDefault: false))
    }
    func testVisibleByDefaultRevealsUngatedSecrets() {
        XCTAssertTrue(SecretVisibility.initiallyRevealed(visibleByDefault: true))
    }
    func testRepromptGateWinsOverVisibleByDefault() {
        XCTAssertFalse(SecretVisibility.initiallyRevealed(visibleByDefault: true, gated: true))
    }
    func testTimeoutDoesNotRehideWhenVisibleByDefault() {
        XCTAssertNil(SecretVisibility.autoHideDelay(visibleByDefault: true, timeout: 30))
    }
    func testTimeoutRules() {
        XCTAssertEqual(SecretVisibility.autoHideDelay(visibleByDefault: false, timeout: 30), 30)
        XCTAssertNil(SecretVisibility.autoHideDelay(visibleByDefault: false, timeout: 0), "0 means never")
        XCTAssertEqual(SecretVisibility.autoHideDelay(visibleByDefault: false, timeout: 0.2), 1)
        XCTAssertEqual(SecretVisibility.autoHideDelay(visibleByDefault: false, timeout: .infinity),
                       SecretDisplay.revealTimeoutSeconds)
    }
}
