import XCTest
@testable import VaultPass

/// `/api/sync` `domains`: decoding in both casings, leniency, and mapping to `EquivalentDomains`.
final class EquivalentDomainsDecodingTests: XCTestCase {
    private func decode(_ domains: Any?) throws -> SyncResponse {
        var json: [String: Any] = [
            "profile": ["id": "account", "email": "test@example.com", "key": "stub", "organizations": []],
            "ciphers": [],
        ]
        if let domains { json["domains"] = domains }
        return try JSONDecoder().decode(SyncResponse.self, from: JSONSerialization.data(withJSONObject: json))
    }

    func testMissingOrNullDomainsDecodeAsNone() throws {
        XCTAssertNil(try decode(nil).domains)
        XCTAssertNil(try decode(NSNull()).domains)
        XCTAssertEqual(EquivalentDomainsMapper.map(nil), .none)
        let empty = try decode(["equivalentDomains": NSNull(), "globalEquivalentDomains": NSNull()])
        XCTAssertEqual(empty.domains, RawDomains())
    }

    func testCustomAndGlobalGroupsDecodeAndExcludedGlobalsAreDropped() throws {
        let response = try decode([
            "equivalentDomains": [["mine.com", "mine.net"]],
            "globalEquivalentDomains": [
                ["type": 0, "domains": ["apple.com", "icloud.com"], "excluded": false],
                ["type": 1, "domains": ["ameritrade.com", "tdameritrade.com"], "excluded": true],
                ["type": 2, "domains": ["amazon.com", "amazon.co.uk"]],
            ],
            "object": "domains",
        ])
        let raw = try XCTUnwrap(response.domains)
        XCTAssertEqual(raw.equivalentDomains, [["mine.com", "mine.net"]])
        XCTAssertEqual(raw.globalEquivalentDomains.map(\.excluded), [false, true, false], "A missing flag reads as on")
        let mapped = EquivalentDomainsMapper.map(raw)
        XCTAssertTrue(mapped.areEquivalent("mine.com", "mine.net"))
        XCTAssertTrue(mapped.areEquivalent("apple.com", "icloud.com"))
        XCTAssertTrue(mapped.areEquivalent("amazon.com", "amazon.co.uk"))
        XCTAssertFalse(mapped.areEquivalent("ameritrade.com", "tdameritrade.com"), "Turned off by the user")
    }

    func testPascalCaseKeysAreRead() throws {
        let response = try decode([
            "EquivalentDomains": [["a.com", "b.com"]],
            "GlobalEquivalentDomains": [["Type": 3, "Domains": ["c.com", "d.com"], "Excluded": true]],
        ])
        let raw = try XCTUnwrap(response.domains)
        XCTAssertEqual(raw.equivalentDomains, [["a.com", "b.com"]])
        XCTAssertEqual(raw.globalEquivalentDomains, [RawGlobalEquivalentDomains(type: 3, domains: ["c.com", "d.com"], excluded: true)])
    }

    func testMalformedGroupsAreSkippedWithoutFailingTheSync() throws {
        let response = try decode([
            "equivalentDomains": [["a.com", "b.com"], "not a group", [1, 2]],
            "globalEquivalentDomains": [["type": 0], ["domains": ["c.com", "d.com"]], "junk"],
        ])
        let raw = try XCTUnwrap(response.domains)
        XCTAssertEqual(raw.equivalentDomains, [["a.com", "b.com"]])
        XCTAssertEqual(raw.globalEquivalentDomains.map(\.domains), [["c.com", "d.com"]])
        XCTAssertNil(try decode("unexpected").domains, "An unreadable domains object reads as none")
    }
}
