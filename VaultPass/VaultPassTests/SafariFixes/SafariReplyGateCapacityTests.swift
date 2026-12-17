import XCTest
@testable import VaultPass

final class SafariReplyGateCapacityTests: XCTestCase {
    func testCapacityEvictsOnlyOldestRequest() {
        let gate = SafariReplyGate()
        for id in 0..<256 { gate.expect(String(id)) }
        gate.expect("256")
        XCTAssertFalse(gate.admit("0"))
        for id in 1...256 { XCTAssertTrue(gate.admit(String(id))) }
    }
    func testRefreshingExistingRequestDoesNotEvictAnother() {
        let gate = SafariReplyGate()
        for id in 0..<256 { gate.expect(String(id)) }
        gate.expect("128")
        gate.expect("256")
        XCTAssertFalse(gate.admit("0"))
        XCTAssertTrue(gate.admit("128"))
    }
}
