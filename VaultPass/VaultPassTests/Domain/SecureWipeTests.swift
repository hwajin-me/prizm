import XCTest
@testable import VaultPass

/// Run with Address Sanitizer these also catch writes outside a slice's buffer.
final class SecureWipeTests: XCTestCase {
    func testWipesAWholeValue() {
        var data = Data(repeating: 7, count: 48)
        data.wipe()
        XCTAssertEqual(data, Data(count: 48))
    }

    func testWipingASliceLeavesItsNeighboursAlone() {
        let blob = Data((0..<64).map { UInt8($0) })
        var tail = blob.suffix(32)
        XCTAssertEqual(tail.startIndex, 32)
        tail.wipe()
        XCTAssertEqual(Data(tail), Data(count: 32))
        XCTAssertEqual(blob, Data((0..<64).map { UInt8($0) }))
    }

    func testKeysCutFromABlobCanBeWiped() throws {
        for _ in 0..<200 {
            var keys = try XCTUnwrap(CryptoKeys(data: Data(repeating: 9, count: 64)))
            XCTAssertEqual(keys.macKey.startIndex, 0, "Keys own their bytes")
            keys.encryptionKey.wipe()
            keys.macKey.wipe()
            XCTAssertEqual(keys.toData(), Data(count: 64))
        }
    }

    func testEmptyValue() {
        var data = Data()
        data.wipe()
        XCTAssertTrue(data.isEmpty)
    }
}
