import XCTest
@testable import VaultPass

/// Bitwarden URI match parity: every rule, bounded regular expressions and equivalent domains.
/// Nothing here touches the process-wide environment except through private instances.
final class URIMatchRulesTests: XCTestCase {
    private nonisolated static let list = """
    // ===BEGIN ICANN DOMAINS===
    com
    net
    uk
    co.uk
    // ===END ICANN DOMAINS===
    """

    private let suffixes = PublicSuffixList(loader: { URIMatchRulesTests.list })
    private let apple = EquivalentDomains(groups: [["apple.com", "icloud.com"], ["amazon.com", "amazon.co.uk"]])

    private func match(_ saved: String, _ requested: String, _ type: URIMatchType? = nil,
                       domains: EquivalentDomains = .none, patterns: URIPatternMatcher = URIPatternMatcher()) -> LoginURIMatch? {
        LoginURI(uri: saved, matchType: type)
            .match(service: requested, suffixes: suffixes, equivalentDomains: domains, patterns: patterns)
    }

    // MARK: - Every rule

    func testBaseDomainIsTheDefaultRule() {
        XCTAssertEqual(match("https://example.com", "https://example.com/login")?.closeness, .exactHost)
        XCTAssertEqual(match("https://example.com", "https://shop.example.com", .domain)?.closeness, .parent)
        XCTAssertEqual(match("https://mail.example.com", "https://shop.example.com")?.closeness, .sibling)
        XCTAssertNil(match("https://example.com", "https://example.net"))
        XCTAssertNil(match("https://example.com", "http://example.com"), "https never matches http")
        XCTAssertNil(match("https://example.com:8443", "https://example.com"), "Ports must agree")
    }

    func testHostRule() {
        XCTAssertNotNil(match("https://example.com/a", "https://example.com/b", .host))
        XCTAssertNil(match("https://example.com", "https://www.example.com", .host))
        XCTAssertNil(match("https://example.com:8443", "https://example.com", .host))
    }

    func testStartsWithRule() {
        XCTAssertNotNil(match("https://example.com/app", "https://example.com/app/settings", .startsWith))
        XCTAssertNil(match("https://example.com/app", "https://example.com/other", .startsWith))
        XCTAssertNil(match("https://example.com/app", "https://www.example.com/app", .startsWith))
    }

    func testExactRule() {
        XCTAssertNotNil(match("https://example.com/login", "https://example.com/login", .exact))
        XCTAssertNil(match("https://example.com/login", "https://example.com/login?next=1", .exact))
    }

    func testNeverRuleNeverMatches() {
        XCTAssertNil(match("https://example.com", "https://example.com", .never))
        XCTAssertNil(match(".*", "https://example.com", .never))
    }

    // MARK: - Regular expressions

    func testPatternIsUnanchoredCaseInsensitiveAndRankedAsSibling() throws {
        let found = try XCTUnwrap(match(#"example\.com/LOGIN"#, "https://example.com/login?x=1", .regularExpression))
        XCTAssertEqual(found.closeness, .sibling, "A pattern can match any site: never auto-selected")
        XCTAssertEqual(found.distance, LoginURIMatch.patternDistance)
        XCTAssertNil(found.savedHost)
        XCTAssertNil(match(#"^https://example\.com/admin"#, "https://example.com/login", .regularExpression))
    }

    func testPatternSearchesTheNormalizedAddress() {
        XCTAssertNotNil(match(#"^https://example\.com/$"#, "HTTPS://EXAMPLE.COM", .regularExpression),
                        "Lower-case scheme and host, and / for an empty path")
        XCTAssertNotNil(match(#"^https://example\.com/$"#, "example.com", .regularExpression),
                        "An address without a scheme is read as https, like the other rules")
    }

    func testPatternNeverSearchesAppLinksOrUserInfo() {
        XCTAssertNil(match(".*", "iosapp://com.example.app", .regularExpression))
        XCTAssertNil(match(".*", "myapp://open", .regularExpression))
        XCTAssertNil(match(".*", "https://user:secret@example.com", .regularExpression))
    }

    func testInvalidPatternIsNoMatchReportedOnceAndCached() {
        let reports = RejectionLog()
        let patterns = URIPatternMatcher(reporter: { reports.append($0) })
        XCTAssertNil(match("(unclosed", "https://example.com", .regularExpression, patterns: patterns))
        XCTAssertNil(match("(unclosed", "https://example.com", .regularExpression, patterns: patterns))
        XCTAssertEqual(reports.values, [.invalid])
        XCTAssertEqual(patterns.compileCount, 1, "A refused pattern is not compiled again")
    }

    func testEmptyAndOverlongPatternsAreRefused() {
        let reports = RejectionLog()
        let patterns = URIPatternMatcher(reporter: { reports.append($0) })
        XCTAssertFalse(patterns.matches(pattern: "", in: "https://example.com/"))
        let atLimit = String(repeating: "a", count: URIPatternMatcher.maxPatternLength - 8) + "|example"
        XCTAssertEqual(atLimit.count, URIPatternMatcher.maxPatternLength)
        XCTAssertTrue(patterns.matches(pattern: atLimit, in: "https://example.com/"), "500 characters are allowed")
        XCTAssertFalse(patterns.matches(pattern: atLimit + "x", in: "https://example.com/"))
        XCTAssertEqual(reports.values, [.invalid, .tooLong])
    }

    func testCompiledPatternsAreCached() {
        let patterns = URIPatternMatcher()
        for _ in 0..<5 { XCTAssertTrue(patterns.matches(pattern: "example", in: "https://example.com/")) }
        XCTAssertEqual(patterns.compileCount, 1)
    }

    func testOverlongAddressIsNotSearchedAndReportedOnce() {
        let reports = RejectionLog()
        let patterns = URIPatternMatcher(reporter: { reports.append($0) })
        let address = "https://example.com/" + String(repeating: "a", count: URIPatternMatcher.maxInputLength)
        XCTAssertFalse(patterns.matches(pattern: "example", in: address))
        XCTAssertFalse(patterns.matches(pattern: "example", in: address))
        XCTAssertEqual(reports.values, [.inputTooLong])
    }

    func testCatastrophicPatternStaysBounded() {
        let reports = RejectionLog()
        let patterns = URIPatternMatcher(reporter: { reports.append($0) })
        let address = "https://" + String(repeating: "a", count: 30) + ".com/"
        let started = Date()
        XCTAssertFalse(patterns.matches(pattern: "^https://(a+)+b", in: address))
        XCTAssertLessThan(Date().timeIntervalSince(started), 2, "The search is time-boxed")
        if reports.values.contains(.timedOut) {
            let compiled = patterns.compileCount
            XCTAssertFalse(patterns.matches(pattern: "^https://(a+)+b", in: address))
            XCTAssertEqual(patterns.compileCount, compiled, "A timed-out pattern is never run again")
        }
    }

    // MARK: - Equivalent domains

    func testEquivalentDomainsMatchBaseDomainAsSibling() throws {
        let found = try XCTUnwrap(match("https://www.apple.com", "https://icloud.com/mail", domains: apple))
        XCTAssertEqual(found.closeness, .sibling, "Listed with its host, never filled without the user")
        XCTAssertGreaterThanOrEqual(found.distance, LoginURIMatch.equivalentDomainDistance)
        XCTAssertEqual(found.savedHost, "www.apple.com")
        XCTAssertNotNil(match("https://amazon.co.uk", "https://www.amazon.com", domains: apple))
        XCTAssertNil(match("https://apple.com", "https://amazon.com", domains: apple), "Another group")
        XCTAssertNil(match("https://apple.com", "https://icloud.com"), "No groups, no equivalence")
    }

    func testEquivalentDomainsApplyOnlyToBaseDomainAndKeepOriginRules() {
        XCTAssertNil(match("https://apple.com", "https://icloud.com", .host, domains: apple))
        XCTAssertNil(match("https://apple.com", "https://icloud.com", .startsWith, domains: apple))
        XCTAssertNil(match("https://apple.com", "https://icloud.com", .exact, domains: apple))
        XCTAssertNil(match("https://apple.com", "http://icloud.com", domains: apple), "https never matches http")
        XCTAssertNil(match("https://apple.com:8443", "https://icloud.com", domains: apple), "Ports must agree")
    }

    func testSameSiteStillRanksAboveEquivalents() {
        let same = match("https://shop.example.com", "https://example.com")
        let groups = EquivalentDomains(groups: [["example.com", "example.net"]])
        let equivalent = match("https://example.net", "https://example.com", domains: groups)
        XCTAssertEqual(same?.closeness, .sibling)
        XCTAssertLessThan(same?.distance ?? .max, equivalent?.distance ?? 0)
    }

    func testEquivalentDomainsNormalizeAndBound() {
        let groups = EquivalentDomains(groups: [
            [" Apple.COM ", "icloud.com.", "apple.com"],
            ["single.com"],
            ["https://evil.com", "a b.com", "user@x.com", "localhost", "ok.com", "fine.net"],
        ])
        XCTAssertEqual(groups.groups, [["apple.com", "icloud.com"], ["fine.net", "ok.com"]])
        XCTAssertEqual(groups.equivalents(of: "ICLOUD.com"), ["apple.com"])
        XCTAssertTrue(groups.areEquivalent("apple.com", "icloud.com"))
        XCTAssertFalse(groups.areEquivalent("apple.com", "apple.com"))
        XCTAssertFalse(groups.areEquivalent("apple.com", "ok.com"))
        XCTAssertEqual(EquivalentDomains.none.fingerprint, 0)
        XCTAssertNotEqual(groups.fingerprint, apple.fingerprint)

        let many = (0..<(EquivalentDomains.maxGroups + 5)).map { ["a\($0).com", "b\($0).com"] }
        XCTAssertEqual(EquivalentDomains(groups: many).groups.count, EquivalentDomains.maxGroups)
        let wide = [(0..<(EquivalentDomains.maxDomainsPerGroup + 5)).map { "d\($0).com" }]
        XCTAssertEqual(EquivalentDomains(groups: wide).groups.first?.count, EquivalentDomains.maxDomainsPerGroup)
    }

    // MARK: - Process environment

    func testConfigurationPublishesAndResetsAPrivateEnvironment() {
        let environment = URIMatchEnvironment()
        URIMatchConfiguration.apply(apple, environment: environment, patterns: URIPatternMatcher())
        XCTAssertEqual(environment.equivalentDomains, apple)
        URIMatchConfiguration.reset(environment: environment)
        XCTAssertEqual(environment.equivalentDomains, .none)
    }

    // MARK: - Safari index

    // The Safari index is Mac only: iOS has no Safari extension.
    #if os(macOS)
    private func login(_ id: String, _ uri: String, _ type: URIMatchType? = nil) -> VaultItem {
        VaultItem(id: id, name: id, isFavorite: false, isDeleted: false, creationDate: Date(), revisionDate: Date(),
                  content: .login(LoginContent(username: "user", password: "pw", uris: [.init(uri: uri, matchType: type)],
                                               totp: nil, notes: nil, customFields: [])))
    }

    func testSafariIndexLooksUpEquivalentSitesAndPatternLoginsInVaultOrder() {
        let items = [login("pattern", #"icloud\.com"#, .regularExpression), login("apple", "https://apple.com"),
                     login("other", "https://example.com"), login("icloud", "https://www.icloud.com")]
        let index = SafariItemIndex(items: items, fingerprint: 1, suffixes: suffixes, equivalentDomains: apple)
        XCTAssertEqual(index.patternLogins, [0])
        XCTAssertEqual(index.logins(forOrigin: "https://icloud.com", in: items, suffixes: suffixes).map(\.id),
                       ["pattern", "apple", "icloud"])
        XCTAssertEqual(index.logins(forOrigin: "https://example.com", in: items, suffixes: suffixes).map(\.id),
                       ["pattern", "other"], "Pattern logins are candidates everywhere; the full match decides")

        let plain = SafariItemIndex(items: items, fingerprint: 1, suffixes: suffixes, equivalentDomains: .none)
        XCTAssertEqual(plain.logins(forOrigin: "https://icloud.com", in: items, suffixes: suffixes).map(\.id),
                       ["pattern", "icloud"])
    }
    #endif
}

/// Collects reporter calls, which may arrive from any thread.
private nonisolated final class RejectionLog: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: [URIPatternMatcher.Rejection] = []
    var values: [URIPatternMatcher.Rejection] { lock.withLock { stored } }
    func append(_ value: URIPatternMatcher.Rejection) { lock.withLock { stored.append(value) } }
}
