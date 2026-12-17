import XCTest
@testable import VaultPass

@MainActor
final class SidebarSelectionTests: XCTestCase {

    private let others: [SidebarSelection] = [
        .allItems, .favorites, .passkeys, .type(.login), .folder("f"), .trash, .newFolder,
        .organization("o"), .collection("c"), .newCollection(organizationId: "o"),
    ]

    func test_verificationCodes_equalsOnlyItself() {
        XCTAssertEqual(SidebarSelection.verificationCodes, .verificationCodes)
        for other in others {
            XCTAssertNotEqual(SidebarSelection.verificationCodes, other)
        }
    }

    func test_verificationCodes_hashesDistinctlyFromEveryOtherCase() {
        let hashes = Set((others + [.verificationCodes]).map(\.hashValue))
        XCTAssertEqual(hashes.count, others.count + 1)
    }

    func testTemplateSelectionsAreDistinctAndNamed() {
        let selections = ItemTemplate.allCases.map(SidebarSelection.template)
        XCTAssertEqual(Set(selections).count, ItemTemplate.allCases.count)
        for template in ItemTemplate.allCases {
            XCTAssertEqual(SidebarSelection.template(template).displayName, template.title)
            XCTAssertNotEqual(SidebarSelection.template(template), .type(.secureNote))
        }
    }

    func test_verificationCodes_displayName() {
        XCTAssertEqual(SidebarSelection.verificationCodes.displayName, "Codes")
    }
}
