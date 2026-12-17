import XCTest
@testable import VaultPass

/// ⌘\ fills only a clear choice (`SafariShortcut.decide`); anything else opens the popover.
final class SafariShortcutTests: XCTestCase {
    private typealias Candidate = SafariShortcut.Candidate

    func testTheOnlyLoginForThisSiteFills() {
        XCTAssertEqual(SafariShortcut.decide([Candidate()]), .fill(0))
        XCTAssertEqual(SafariShortcut.decide([Candidate(), Candidate(sibling: true)]), .fill(0),
                       "a login saved for another subdomain does not compete")
    }

    func testAMarkedTopRowFillsAmongSeveral() {
        XCTAssertEqual(SafariShortcut.decide([Candidate(marked: true), Candidate(), Candidate()]), .fill(0))
    }

    func testSeveralEqualLoginsOpenThePopover() {
        XCTAssertEqual(SafariShortcut.decide([Candidate(), Candidate()]), .choose)
    }

    func testNothingOrOnlyAnotherSubdomainOpensThePopover() {
        XCTAssertEqual(SafariShortcut.decide([]), .choose)
        XCTAssertEqual(SafariShortcut.decide([Candidate(sibling: true)]), .choose)
        XCTAssertEqual(SafariShortcut.decide([Candidate(sibling: true, marked: true)]), .choose,
                       "the popover never preselects another subdomain's login either")
    }

    func testASignInWithRowMakesTheChoiceOpen() {
        XCTAssertEqual(SafariShortcut.decide([Candidate(marked: true)], hiddenRows: 1), .choose)
    }
}
