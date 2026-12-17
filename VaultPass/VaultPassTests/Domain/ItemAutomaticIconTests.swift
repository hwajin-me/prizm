import XCTest
@testable import VaultPass

final class ItemAutomaticIconTests: XCTestCase {
    func testWebsiteWinsForEveryCategory() {
        for type in ItemType.allCases {
            XCTAssertEqual(ItemAutomaticIcon.choose(type: type, websites: ["https://example.com/path"], name: "Test"), .website("example.com"))
        }
    }

    func testRejectsNonWebsiteSchemesAndContinuesToUsableWebsite() {
        XCTAssertEqual(ItemAutomaticIcon.choose(type: .card, websites: ["file:///tmp/icon", "https://example.com"], name: "Test"), .website("example.com"))
    }

    func testSchemeLessWebsite() {
        XCTAssertEqual(ItemAutomaticIcon.choose(type: .login, websites: ["example.com/path"], name: "Test"), .website("example.com"))
    }

    func testFallbacks() {
        XCTAssertEqual(ItemAutomaticIcon.choose(type: .card, name: "Test", brand: "Visa"), .text("VISA"))
        XCTAssertEqual(ItemAutomaticIcon.choose(type: .identity, name: "Ada Lovelace"), .text("AL"))
        for type in [ItemType.login, .secureNote, .sshKey] {
            XCTAssertEqual(ItemAutomaticIcon.choose(type: type, name: "Test"), .symbol(type.sfSymbol))
        }
        XCTAssertEqual(ItemAutomaticIcon.choose(type: .secureNote, name: "Test", symbol: "airplane"), .symbol("airplane"))
    }
}
