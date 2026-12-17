import XCTest
@testable import VaultPass

/// VoiceOver must tell apart two accounts with one email on different servers.
@MainActor
final class AccountLabelTests: XCTestCase {
    private let first = AccountSummary(id: "a", email: "name@example.com", name: nil, serverHost: "vault.example.com")
    private let second = AccountSummary(id: "b", email: "name@example.com", name: nil, serverHost: "other.example.net")

    func testActionLabelsNameTheServer() {
        XCTAssertEqual(first.switchActionLabel, "Switch to name@example.com on vault.example.com")
        XCTAssertEqual(first.signOutActionLabel, "Sign out of name@example.com on vault.example.com")
    }

    func testSameEmailOnTwoServersReadsDifferently() {
        XCTAssertNotEqual(first.switchActionLabel, second.switchActionLabel)
        XCTAssertNotEqual(first.signOutActionLabel, second.signOutActionLabel)
        XCTAssertNotEqual(first.accessibilityDescription, second.accessibilityDescription)
    }
}
