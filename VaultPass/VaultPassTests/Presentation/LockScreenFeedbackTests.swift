import XCTest
@testable import VaultPass

/// When the lock, sign-in and two-step screens shake their field on a rejection.
final class LockScreenFeedbackTests: XCTestCase {

    func testNewErrorShakes() {
        XCTAssertTrue(LockScreenFeedback.shouldShake(previous: nil, current: "Invalid master password.",
                                                     reduceMotion: false))
    }

    func testChangedErrorShakesAgain() {
        XCTAssertTrue(LockScreenFeedback.shouldShake(previous: "Enter your master password.",
                                                     current: "Invalid master password.",
                                                     reduceMotion: false))
    }

    func testClearingTheErrorDoesNotShake() {
        XCTAssertFalse(LockScreenFeedback.shouldShake(previous: "Invalid master password.", current: nil,
                                                      reduceMotion: false))
    }

    func testEmptyErrorDoesNotShake() {
        XCTAssertFalse(LockScreenFeedback.shouldShake(previous: nil, current: "", reduceMotion: false))
    }

    func testSameErrorDoesNotShakeTwice() {
        XCTAssertFalse(LockScreenFeedback.shouldShake(previous: "Invalid master password.",
                                                      current: "Invalid master password.",
                                                      reduceMotion: false))
    }

    func testReduceMotionNeverShakes() {
        XCTAssertFalse(LockScreenFeedback.shouldShake(previous: nil, current: "Invalid master password.",
                                                      reduceMotion: true))
    }

    /// The field must settle exactly where it started, and the first move must be visible.
    func testShakePatternEndsAtRest() {
        XCTAssertEqual(LockScreenFeedback.shakePattern.last, 0)
        XCTAssertEqual(LockScreenFeedback.shakePattern.count, 5, "RejectionShake reads five keyframes")
        XCTAssertNotEqual(LockScreenFeedback.shakePattern.first, 0)
        XCTAssertTrue(LockScreenFeedback.shakePattern.allSatisfy { abs($0) <= 1 },
                      "No step moves further than the travel token")
    }
}
