import XCTest
@testable import VaultPass

/// Fixtures shared by the Security Check tests. Passwords are synthetic.
enum SecurityCheckFixtures {
    /// 2026-12-16 12:00 UTC.
    static let now = ItemTemplate.dateCalendar.date(from: DateComponents(year: 2026, month: 12, day: 16, hour: 12))!
    static let strong = "x7$Kp9!mQ2#vL4&n"

    static func login(_ id: String, password: String?, uris: [String] = [], revision: Date = now,
                      deleted: Bool = false, reprompt: Int = 0, organizationId: String? = nil,
                      access: ItemAccess = .unrestricted) -> VaultItem {
        VaultItem(id: id, name: "Item \(id)", isFavorite: false, isDeleted: deleted,
                  creationDate: revision, revisionDate: revision,
                  content: .login(LoginContent(username: "user", password: password,
                                               uris: uris.map { LoginURI(uri: $0, matchType: nil) },
                                               totp: nil, notes: nil, customFields: [])),
                  reprompt: reprompt, organizationId: organizationId, access: access)
    }

    static func card(_ id: String, month: String, year: String) -> VaultItem {
        VaultItem(id: id, name: "Card \(id)", isFavorite: false, isDeleted: false,
                  creationDate: now, revisionDate: now,
                  content: .card(CardContent(cardholderName: nil, brand: nil, number: nil, expMonth: month,
                                             expYear: year, code: nil, notes: nil, customFields: [])))
    }

    static func passport(_ id: String, expiry: String) -> VaultItem {
        let fields = [CustomField(name: "vaultpass:template", value: "passport", type: .text, linkedId: nil),
                      CustomField(name: "vaultpass:passport.expiry", value: expiry, type: .text, linkedId: nil)]
        return VaultItem(id: id, name: "Passport \(id)", isFavorite: false, isDeleted: false,
                         creationDate: now, revisionDate: now,
                         content: .identity(IdentityContent(title: nil, firstName: nil, middleName: nil, lastName: nil,
                             address1: nil, address2: nil, address3: nil, city: nil, state: nil, postalCode: nil,
                             country: nil, company: nil, email: nil, phone: nil, ssn: nil, username: nil,
                             passportNumber: nil, licenseNumber: nil, notes: nil, customFields: fields)))
    }

    static func note(_ id: String, fields: [CustomField]) -> VaultItem {
        VaultItem(id: id, name: "Note \(id)", isFavorite: false, isDeleted: false,
                  creationDate: now, revisionDate: now,
                  content: .secureNote(SecureNoteContent(notes: nil, customFields: fields)))
    }

    static func softwareLicense(_ id: String, expiry: String) -> VaultItem {
        note(id, fields: [CustomField(name: "vaultpass:template", value: "software-license", type: .text, linkedId: nil),
                          CustomField(name: "vaultpass:license.expiry", value: expiry, type: .text, linkedId: nil)])
    }
}

final class SecurityCheckAnalyzerTests: XCTestCase {
    private typealias F = SecurityCheckFixtures

    private func analyze(_ items: [VaultItem], collections: [OrgCollection] = []) throws -> SecurityReport {
        try SecurityCheckAnalyzer.analyze(items, collections: collections, now: F.now)
    }

    private func ids(_ report: SecurityReport, _ kind: SecurityIssueKind) -> Set<String> {
        Set(report.issues.filter { $0.kind == kind }.map(\.itemID))
    }

    func testReusedAndWeakPasswords() throws {
        let report = try analyze([
            F.login("a", password: "Sunflower2024!"),
            F.login("b", password: "Sunflower2024!"),
            F.login("c", password: F.strong),
            F.login("d", password: nil),
        ])
        XCTAssertEqual(ids(report, .reused), ["a", "b"])
        XCTAssertEqual(ids(report, .weak), ["a", "b"])
        XCTAssertEqual(report.passwordCount, 3)
        let details = report.issues.filter { $0.kind == .reused }.map(\.detail)
        XCTAssertEqual(details, [.reused(group: 1, size: 2), .reused(group: 1, size: 2)])
    }

    func testDifferentUnicodeFormsAreNotReused() throws {
        let report = try analyze([
            F.login("a", password: "caf\u{00E9}-Bridge-71-lamp"),
            F.login("b", password: "cafe\u{0301}-Bridge-71-lamp"),
        ])
        XCTAssertEqual(ids(report, .reused), [])
    }

    func testResultsNeverContainPasswords() throws {
        let secret = "Sunflower2024!"
        let report = try analyze([F.login("a", password: secret), F.login("b", password: secret)])
        XCTAssertFalse(String(describing: report).contains(secret))
    }

    func testHiddenPasswordsAndTrashAreExcludedFromPasswordChecks() throws {
        let hidden = ItemAccess(viewPassword: false)
        let report = try analyze([
            F.login("mine", password: "shared-Password#2020"),
            F.login("org", password: "shared-Password#2020", organizationId: "o1", access: hidden),
            F.login("trash", password: "shared-Password#2020", deleted: true),
        ])
        XCTAssertTrue(ids(report, .reused).isEmpty)
        XCTAssertNil(report.items["trash"])
        XCTAssertNotNil(report.items["org"])
    }

    func testInsecureWebsitesIgnoreLocalNetworkHosts() throws {
        let report = try analyze([
            F.login("public", password: nil, uris: ["http://example.com/login", "HTTP://shop.example.org"]),
            F.login("router", password: nil, uris: ["http://192.168.1.1", "http://localhost:8080", "http://nas.local"]),
            F.login("secure", password: nil, uris: ["https://example.com", "example.com", "androidapp://com.example"]),
        ])
        XCTAssertEqual(ids(report, .insecureWebsite), ["public"])
        XCTAssertEqual(report.issues.first { $0.kind == .insecureWebsite }?.detail, .insecureWebsites(count: 2))
    }

    func testLocalHostClassification() {
        for host in ["localhost", "127.0.0.1", "10.0.0.8", "172.20.1.1", "192.168.0.1", "169.254.3.4", "printer.local", "router.home.arpa", "[::1]"] {
            XCTAssertTrue(SecurityCheckAnalyzer.isLocalHost(host), host)
        }
        for host in ["example.com", "172.32.0.1", "8.8.8.8", "192.169.0.1"] {
            XCTAssertFalse(SecurityCheckAnalyzer.isLocalHost(host), host)
        }
    }

    func testCardExpiry() throws {
        let report = try analyze([
            F.card("lastMonth", month: "11", year: "2026"),
            F.card("thisMonth", month: "12", year: "2026"),
            F.card("soon", month: "1", year: "27"),
            F.card("later", month: "06", year: "2030"),
            F.card("garbage", month: "13", year: "2027"),
        ])
        XCTAssertEqual(ids(report, .expired), ["lastMonth"])
        XCTAssertEqual(ids(report, .expiringSoon), ["thisMonth", "soon"])
    }

    func testDocumentExpiryUsesLongerNoticeForPassports() throws {
        let report = try analyze([
            F.passport("passport", expiry: "2027-05-01"),
            F.softwareLicense("license", expiry: "2027-05-01"),
            F.softwareLicense("expiredLicense", expiry: "2026-12-15"),
            F.passport("today", expiry: "2026-12-16"),
        ])
        XCTAssertEqual(ids(report, .expiringSoon), ["passport", "today"])
        XCTAssertEqual(ids(report, .expired), ["expiredLicense"])
    }

    func testMembershipExpiryFromCustomField() throws {
        let report = try analyze([
            F.note("gym", fields: [CustomField(name: "Expiry Date", value: "2026-01-31", type: .text, linkedId: nil)]),
            F.note("club", fields: [CustomField(name: "valid until:", value: "2027-01-10", type: .text, linkedId: nil)]),
            F.note("hiddenField", fields: [CustomField(name: "Expires", value: "2020-01-01", type: .hidden, linkedId: nil)]),
            F.note("badDate", fields: [CustomField(name: "Expires", value: "2026-02-30", type: .text, linkedId: nil)]),
        ])
        XCTAssertEqual(ids(report, .expired), ["gym"])
        XCTAssertEqual(ids(report, .expiringSoon), ["club"])
    }

    func testISODayParsingIsStrict() {
        let calendar = ItemTemplate.dateCalendar
        XCTAssertNotNil(SecurityCheckAnalyzer.isoDay("2027-02-28", calendar: calendar))
        XCTAssertNil(SecurityCheckAnalyzer.isoDay("2027-02-29", calendar: calendar))
        XCTAssertNil(SecurityCheckAnalyzer.isoDay("2027-2-28", calendar: calendar))
        XCTAssertNil(SecurityCheckAnalyzer.isoDay("28/02/2027", calendar: calendar))
    }

    func testUnchangedPasswordsAreInformational() throws {
        let old = ItemTemplate.dateCalendar.date(byAdding: .year, value: -4, to: F.now)!
        let recent = ItemTemplate.dateCalendar.date(byAdding: .year, value: -1, to: F.now)!
        let report = try analyze([
            F.login("old", password: F.strong + "1", revision: old),
            F.login("recent", password: F.strong + "2", revision: recent),
            F.login("noPassword", password: nil, revision: old),
        ])
        XCTAssertEqual(ids(report, .unchangedPassword), ["old"])
        XCTAssertTrue(SecurityIssueKind.unchangedPassword.isInformational)
    }

    func testBreachCandidatesSkipReprompt() {
        let set = SecurityCheckAnalyzer.breachCandidates(in: [
            F.login("plain", password: "one"),
            F.login("protected", password: "two", reprompt: 1),
            F.login("hidden", password: "three", organizationId: "o", access: ItemAccess(viewPassword: false)),
            F.login("trash", password: "four", deleted: true),
            F.login("empty", password: nil),
        ], collections: [])
        XCTAssertEqual(set.candidates.map(\.itemID), ["plain"])
        XCTAssertEqual(set.skippedProtectedCount, 1)
        XCTAssertEqual(Set(set.revisions.keys), ["plain"])
    }

    func testCancellationStopsAnalysis() async {
        let items = (0..<1_000).map { F.login("\($0)", password: "pw\($0)") }
        let task = Task<SecurityReport, Error> {
            while !Task.isCancelled { await Task.yield() }
            return try SecurityCheckAnalyzer.analyze(items, collections: [], now: SecurityCheckFixtures.now)
        }
        task.cancel()
        do {
            _ = try await task.value
            XCTFail("expected cancellation")
        } catch {
            XCTAssertTrue(error is CancellationError)
        }
    }

    func testFiveThousandItemsInOnePass() throws {
        let items = (0..<5_000).map { index in
            F.login("\(index)", password: index % 10 == 0 ? "Shared-\(index % 50)-Pass!" : "Unique-\(index)-x7$Kp9!mQ2",
                    uris: index % 7 == 0 ? ["http://site\(index).example.com"] : ["https://site\(index).example.com"])
        }
        let start = Date()
        let report = try analyze(items)
        XCTAssertLessThan(Date().timeIntervalSince(start), 10)
        XCTAssertEqual(report.items.count, 5_000)
        XCTAssertEqual(ids(report, .reused).count, 500)
        XCTAssertEqual(ids(report, .insecureWebsite).count, 715)
    }
}
