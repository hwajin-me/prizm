import XCTest
@testable import VaultPass

@MainActor
final class OptionKeyMonitorTests: XCTestCase {

    func testInitialState_isOptionHeldIsFalse() {
        let monitor = OptionKeyMonitor()
        XCTAssertFalse(monitor.isOptionHeld)
    }
}
