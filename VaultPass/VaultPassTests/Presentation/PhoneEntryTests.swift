import XCTest
@testable import VaultPass

final class PhoneEntryTests: XCTestCase {
    func testInternationalValueSplitsIntoCodeAndTypedRest() {
        let entry = PhoneEntry(stored: "+82 10-1234-5678")
        XCTAssertEqual(entry.callingCode, "82")
        XCTAssertEqual(entry.local, "10-1234-5678")
        XCTAssertEqual(entry.stored, "+82 10-1234-5678", "round-trips unchanged")
    }

    func testValuesWithoutPlusStayExactlyAsTyped() {
        for raw in ["010-1234-5678", "0082 10 1234 5678", "call the office", "  (415) 555-2671 "] {
            let entry = PhoneEntry(stored: raw)
            XCTAssertNil(entry.callingCode, raw)
            XCTAssertEqual(entry.stored, raw)
        }
    }

    func testEmptyNumberWithCodeStoresNothing() {
        XCTAssertEqual(PhoneEntry(callingCode: "1", local: "").stored, "")
    }

    func testDisplayFallsBackToStoredText() {
        XCTAssertEqual(PhoneDisplay.text("call the office"), "call the office")
        XCTAssertNil(PhoneDisplay.telURL("call the office"))
        XCTAssertEqual(PhoneDisplay.telURL("+82 10-1234-5678")?.absoluteString, "tel:+821012345678")
    }
}
