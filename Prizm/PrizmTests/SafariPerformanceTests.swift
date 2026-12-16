import XCTest
@testable import Prizm

/// Speed budgets for the Safari path (unrun here; budgets are generous for CI machines).
/// Targets: first rows under 100 ms and a fill under 150 ms with 5,000 items.
final class SafariPerformanceTests: XCTestCase {
    /// 4,000 logins on 1,000 sites, 500 cards and 500 identities.
    private static let vault: [VaultItem] = (0..<5000).map { i in
        let content: ItemContent
        switch i % 10 {
        case 8:
            content = .card(CardContent(cardholderName: "Holder \(i)", brand: "Visa", number: "4111111111\(String(format: "%06d", i))",
                                        expMonth: "12", expYear: "2030", code: "123", notes: nil, customFields: []))
        case 9:
            content = .identity(IdentityContent(title: nil, firstName: "Ann", middleName: nil, lastName: "Lee \(i)", address1: nil, address2: nil,
                                                address3: nil, city: nil, state: nil, postalCode: nil, country: nil, company: nil, email: nil,
                                                phone: nil, ssn: nil, username: nil, passportNumber: nil, licenseNumber: nil, notes: nil, customFields: []))
        default:
            content = .login(LoginContent(username: "user\(i)", password: "pw\(i)",
                                          uris: [.init(uri: "https://www.site\(i % 1000).com/login", matchType: nil)],
                                          totp: i % 7 == 0 ? "JBSWY3DPEHPK3PXP" : nil, notes: nil, customFields: []))
        }
        return VaultItem(id: "item-\(i)", name: "Item \(i)", isFavorite: i % 13 == 0, isDeleted: false,
                         creationDate: Date(timeIntervalSince1970: 0), revisionDate: Date(timeIntervalSince1970: Double(i)), content: content)
    }

    /// The 100 ms target is for Release builds; unoptimised Debug code runs a few times slower.
    #if DEBUG
    private static let slowdown = 3
    #else
    private static let slowdown = 1
    #endif
    private static let firstListingBudget: Duration = .milliseconds(100) * slowdown

    private func summaries(_ kind: String, host: String = "site42.com") throws -> Data {
        try JSONSerialization.data(withJSONObject: ["version": 1, "action": "summaries", "kind": kind, "origin": "https://\(host)",
                                                    "topOrigin": "https://\(host)", "confirmHTTP": false, "confirmFrame": false,
                                                    "tabID": 1, "frameID": 0])
    }

    func testIndexBuildAndLookup() throws {
        let items = Self.vault
        let fingerprint = SafariItemIndex.fingerprint(items)
        measure {
            let index = SafariItemIndex(items: items, fingerprint: fingerprint)
            XCTAssertEqual(index.logins[SafariItemIndex.site("site42.com")]?.count, 5)
        }
        let index = SafariItemIndex(items: items, fingerprint: fingerprint)
        let request = try SafariFillRequest.decode(summaries("login"))
        let clock = ContinuousClock()
        let elapsed = clock.measure { for _ in 0..<1000 { _ = index.candidates(for: request, in: items) } }
        XCTAssertLessThan(elapsed, .milliseconds(50) * Self.slowdown, "1,000 lookups")
    }

    func testSummariesWithFiveThousandItemsStayUnderBudget() async throws {
        let items = Self.vault
        let session = SafariFillSession()
        let clock = ContinuousClock()
        // First request builds the index; the budget includes it.
        let first = try await clock.measure {
            _ = try await session.handle(summaries("login"), peerTrusted: true, generation: 1, items: items)
        }
        XCTAssertLessThan(first, Self.firstListingBudget, "First listing, index included")
        for kind in ["login", "card", "identity", "otp"] {
            let elapsed = try await clock.measure {
                _ = try await session.handle(summaries(kind), peerTrusted: true, generation: 1, items: items)
            }
            XCTAssertLessThan(elapsed, .milliseconds(30) * Self.slowdown, kind)
        }
        // The fingerprint check alone, per request.
        let check = clock.measure { _ = SafariItemIndex.fingerprint(items) }
        XCTAssertLessThan(check, .milliseconds(10) * Self.slowdown)
    }

    func testIndexFindsExactlyWhatFullMatchingFinds() throws {
        let items = Self.vault
        let index = SafariItemIndex(items: items, fingerprint: 0)
        for host in ["site42.com", "www.site7.com", "login.site999.com", "other.test"] {
            let request = try SafariFillRequest.decode(summaries("login", host: host))
            let full = items.filter { SafariFillProjection.eligible($0, request: request) }.map(\.id)
            let indexed = index.candidates(for: request, in: items).filter { SafariFillProjection.eligible($0, request: request) }.map(\.id)
            XCTAssertEqual(indexed, full, host)
        }
    }
}
