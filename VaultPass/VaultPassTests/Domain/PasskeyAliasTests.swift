import XCTest
@testable import VaultPass

final class PasskeyAliasTests: XCTestCase {
    func testBounds() {
        let entries = Dictionary(uniqueKeysWithValues: (0..<400).map {
            (String(format: "%064x", $0), PasskeyAlias(value: String(repeating: "x", count: 100), modifiedAt: Date(), writer: "a"))
        })
        let bounded = PasskeyAlias.bounded(entries)
        XCTAssertEqual(bounded.count, PasskeyAlias.limit)
        XCTAssertTrue(bounded.values.allSatisfy { $0.value?.count == 64 })
    }
    func testTrimLimitAndRemove() {
        XCTAssertEqual(PasskeyAlias.normalized("  Work \n"), "Work")
        XCTAssertNil(PasskeyAlias.normalized(" \n"))
        XCTAssertEqual(PasskeyAlias.normalized(String(repeating: "a", count: 100))?.count, 64)
    }
    func testMergePreservesIndependentChangesAndRemoval() {
        let a = String(repeating: "a", count: 64), b = String(repeating: "b", count: 64)
        let old = PasskeyAlias(value: "Work", modifiedAt: .distantPast, writer: "a")
        let removal = PasskeyAlias(value: nil, modifiedAt: .distantFuture, writer: "b")
        let merged = PasskeyAlias.merge([a: old, b: old], [a: removal])
        XCTAssertNil(merged[a]?.value)
        XCTAssertEqual(merged[b], old)
        XCTAssertEqual(merged, PasskeyAlias.merge([a: removal], [a: old, b: old]))
    }

    func testNamesAndRemovalMarkersDoNotEvictEachOther() {
        var entries: [String: PasskeyAlias] = [:]
        for i in 0..<PasskeyAlias.limit {
            entries[String(format: "%064x", i)] = PasskeyAlias(value: nil, modifiedAt: Date(timeIntervalSince1970: 1000), writer: "a")
        }
        let named = String(repeating: "f", count: 64)
        entries[named] = PasskeyAlias(value: "Work", modifiedAt: Date(timeIntervalSince1970: 1), writer: "a")
        let result = PasskeyAlias.bounded(entries)
        XCTAssertEqual(result.count, PasskeyAlias.limit + 1)
        XCTAssertEqual(result[named]?.value, "Work")
    }
}
