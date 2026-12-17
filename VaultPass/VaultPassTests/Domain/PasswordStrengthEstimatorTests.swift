import XCTest
@testable import VaultPass

final class PasswordStrengthEstimatorTests: XCTestCase {

    func testNotoriousPasswordsAndVariantsAreWeak() {
        for password in ["password", "P@ssw0rd!", "password123", "123456", "qwerty", "Letmein2024", "trustno1"] {
            let estimate = PasswordStrengthEstimator.estimate(password)
            XCTAssertTrue(estimate.isWeak, "expected weak: \(password.count) chars")
            XCTAssertTrue(estimate.isCommon)
        }
    }

    func testWordWithTailPatternIsWeak() {
        // Looks complex (upper, lower, digits, symbol) but follows the most common human pattern.
        XCTAssertTrue(PasswordStrengthEstimator.isWeak("Sunflower2024!"))
        XCTAssertTrue(PasswordStrengthEstimator.isWeak("bluebird7"))
    }

    func testRepeatsSequencesAndKeyboardWalksAreWeak() {
        XCTAssertTrue(PasswordStrengthEstimator.isWeak("aaaaaaaaaaaaaaaa"))
        XCTAssertTrue(PasswordStrengthEstimator.isWeak("abcdefgh12345678"))
        XCTAssertTrue(PasswordStrengthEstimator.isWeak("asdfghjkl;"))
    }

    func testShortPasswordsAreWeak() {
        XCTAssertTrue(PasswordStrengthEstimator.isWeak("Xq7#k"))
        XCTAssertTrue(PasswordStrengthEstimator.isWeak(""))
        XCTAssertEqual(PasswordStrengthEstimator.estimate("").bits, 0)
    }

    func testRandomLongPasswordsAreNotFlagged() {
        XCTAssertFalse(PasswordStrengthEstimator.isWeak("x7$Kp9!mQ2#vL4&n"))
        XCTAssertFalse(PasswordStrengthEstimator.isWeak("qhzvtxmbkwrjpfdnsylc"))
        XCTAssertFalse(PasswordStrengthEstimator.isWeak("correct-horse-battery-staple"))
    }

    func testRepeatedCharactersScoreLowerThanVariedOnes() {
        let repeated = PasswordStrengthEstimator.estimate("zzzzzzzzzz").bits
        let varied = PasswordStrengthEstimator.estimate("zqmxwkvjpb").bits
        XCTAssertLessThan(repeated, varied)
    }
}
