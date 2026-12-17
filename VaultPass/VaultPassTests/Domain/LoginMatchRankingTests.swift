import XCTest
@testable import VaultPass

/// Public Suffix List lookups, base-domain URI matching and login ordering.
/// Uses a small inline list so results do not change with list updates; one test checks
/// that the bundled list loads.
final class LoginMatchRankingTests: XCTestCase {

    private nonisolated static let list = """
    // This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
    // ===BEGIN ICANN DOMAINS===
    com
    io
    jp
    co.jp
    kr
    co.kr
    *.kawasaki.jp
    !city.kawasaki.jp
    テスト
    // ===END ICANN DOMAINS===
    // ===BEGIN PRIVATE DOMAINS===
    github.io
    // ===END PRIVATE DOMAINS===
    """

    private let suffixes = PublicSuffixList(loader: { LoginMatchRankingTests.list })
    private let unavailable = PublicSuffixList(loader: { throw CocoaError(.fileNoSuchFile) })

    // MARK: - Public Suffix List

    func testRegistrableDomains() {
        XCTAssertEqual(suffixes.registrableDomain(for: "www.shop.example.co.kr"), "example.co.kr")
        XCTAssertEqual(suffixes.registrableDomain(for: "a.b.c.example.co.jp"), "example.co.jp")
        XCTAssertEqual(suffixes.registrableDomain(for: "alice.github.io"), "alice.github.io")
        XCTAssertEqual(suffixes.registrableDomain(for: "docs.alice.github.io"), "alice.github.io")
        XCTAssertEqual(suffixes.registrableDomain(for: "Example.COM."), "example.com")
        XCTAssertNil(suffixes.registrableDomain(for: "co.kr"), "A public suffix has no owner")
        XCTAssertNil(suffixes.registrableDomain(for: "github.io"))
    }

    func testWildcardAndExceptionRules() {
        XCTAssertNil(suffixes.registrableDomain(for: "foo.kawasaki.jp"))
        XCTAssertEqual(suffixes.registrableDomain(for: "a.foo.kawasaki.jp"), "a.foo.kawasaki.jp")
        XCTAssertEqual(suffixes.registrableDomain(for: "city.kawasaki.jp"), "city.kawasaki.jp")
        XCTAssertEqual(suffixes.registrableDomain(for: "www.city.kawasaki.jp"), "city.kawasaki.jp")
    }

    func testIPAddressesSingleLabelsAndIDN() {
        XCTAssertNil(suffixes.registrableDomain(for: "192.168.1.10"))
        XCTAssertNil(suffixes.registrableDomain(for: "[::1]"))
        XCTAssertNil(suffixes.registrableDomain(for: "localhost"))
        XCTAssertTrue(PublicSuffixList.isIPAddress("10.0.0.1"))
        XCTAssertFalse(PublicSuffixList.isIPAddress("10.0.0.256"))
        XCTAssertEqual(Punycode.decode("bcher-kva"), "bücher")
        XCTAssertEqual(suffixes.registrableDomain(for: "www.xn--r8jz45g.xn--zckzah"), "例え.テスト")
        XCTAssertEqual(suffixes.registrableDomain(for: "www.例え.テスト"), "例え.テスト")
    }

    func testUnreadableListFailsClosed() {
        XCTAssertFalse(unavailable.isAvailable)
        XCTAssertNil(unavailable.registrableDomain(for: "www.example.com"))
        let uri = LoginURI(uri: "https://example.com", matchType: nil)
        XCTAssertNotNil(uri.match(service: "https://example.com/login", suffixes: unavailable))
        XCTAssertNil(uri.match(service: "https://www.example.com", suffixes: unavailable), "Exact host only")
    }

    func testBundledListLoads() {
        XCTAssertTrue(PublicSuffixList.shared.isAvailable)
        XCTAssertEqual(PublicSuffixList.shared.registrableDomain(for: "bob.github.io"), "bob.github.io")
        XCTAssertEqual(PublicSuffixList.shared.registrableDomain(for: "www.naver.co.kr"), "naver.co.kr")
    }

    // MARK: - URI matching

    private func match(_ saved: String, _ requested: String, _ type: URIMatchType? = nil) -> LoginURIMatch? {
        LoginURI(uri: saved, matchType: type).match(service: requested, suffixes: suffixes)
    }

    func testBaseDomainClosenessAndSuffixBoundary() {
        XCTAssertEqual(match("https://example.co.kr", "https://shop.example.co.kr")?.closeness, .parent)
        XCTAssertEqual(match("https://example.co.kr", "https://a.b.example.co.kr")?.distance, 2)
        XCTAssertEqual(match("https://mail.example.co.kr", "https://shop.example.co.kr")?.closeness, .sibling)
        XCTAssertEqual(match("https://www.example.co.jp", "https://example.co.jp")?.closeness, .exactHost)
        XCTAssertNil(match("https://example.co.kr", "https://other.co.kr"))
        XCTAssertNil(match("https://co.kr", "https://example.co.kr"), "Never across a public suffix")
        XCTAssertNil(match("https://alice.github.io", "https://bob.github.io"))
        XCTAssertEqual(match("https://alice.github.io", "https://docs.alice.github.io")?.closeness, .parent)
        XCTAssertNil(match("https://example.com", "https://example.com.evil.com"))
    }

    func testStoredRulesKeepTheirMeaning() {
        XCTAssertNil(match("https://example.com", "https://shop.example.com", .host))
        XCTAssertNotNil(match("https://example.com", "https://example.com/a", .host))
        XCTAssertNil(match("https://example.com/a", "https://shop.example.com/a", .startsWith))
        // A pattern matches as a sibling: listed, never chosen without the user (URIMatchRulesTests).
        XCTAssertEqual(match(#"^https://example\.com/"#, "https://example.com", .regularExpression)?.closeness, .sibling)
        XCTAssertNil(match("https://example.com", "https://example.com", .never))
    }

    func testStartsWithComparesQueryAndFragment() {
        XCTAssertNotNil(match("https://example.com/login?tenant=a", "https://example.com/login?tenant=a&x=1", .startsWith))
        XCTAssertNil(match("https://example.com/login?tenant=a", "https://example.com/login?tenant=b", .startsWith))
        XCTAssertNil(match("https://example.com/app#admin", "https://example.com/app#user", .startsWith))
        XCTAssertNil(match("https://example.com/login", "http://example.com/login", .startsWith))
        XCTAssertNil(match("https://example.com/admin/", "https://example.com/administrator", .startsWith))
        XCTAssertNotNil(match("https://example.com/admin/", "https://example.com/admin/users", .startsWith))
    }

    func testUsageLogIsBoundedAndClearable() {
        let store = AppDefaults.ephemeral()
        for index in 0..<(LoginUsage.limit + 5) {
            LoginUsage.record(itemID: "item-\(index)", at: Date(timeIntervalSince1970: Double(index)), in: store)
        }
        let used = LoginUsage.lastUsed(in: store)
        XCTAssertEqual(used.count, LoginUsage.limit)
        XCTAssertNil(used["item-0"], "Oldest dropped")
        XCTAssertEqual(used["item-\(LoginUsage.limit + 4)"], Date(timeIntervalSince1970: Double(LoginUsage.limit + 4)))
        LoginUsage.clear(in: store)
        XCTAssertTrue(LoginUsage.lastUsed(in: store).isEmpty)
        XCTAssertTrue(LoginUsage.lastUsed(in: nil).isEmpty)
    }

    func testSchemeAndPortProtection() {
        XCTAssertNil(match("https://example.com", "http://shop.example.com"))
        XCTAssertNil(match("https://example.com:8443", "https://shop.example.com"))
        XCTAssertNotNil(match("https://example.com:8443", "https://shop.example.com:8443"))
        XCTAssertNil(match("https://192.168.1.10", "https://192.168.1.11"))
        XCTAssertNotNil(match("http://192.168.1.10:8080", "http://192.168.1.10:8080/admin"))
    }

    // MARK: - Ranking

    private func login(_ id: String, _ name: String, uri: String, favorite: Bool = false, priority: String? = nil) -> VaultItem {
        let fields = priority.map { [CustomField(name: LoginMatchRanking.defaultPriorityFieldName, value: $0, type: .text, linkedId: nil)] } ?? []
        return VaultItem(id: id, name: name, isFavorite: favorite, isDeleted: false, creationDate: Date(), revisionDate: Date(),
                         content: .login(LoginContent(username: "u", password: "p", uris: [LoginURI(uri: uri, matchType: nil)],
                                                      totp: nil, notes: nil, customFields: fields)))
    }

    func testDefaultOrderIsPriorityThenClosenessThenFavoriteThenName() {
        let items = [login("sib", "A sibling", uri: "https://mail.example.com", favorite: true),
                     login("par", "B parent", uri: "https://example.com"),
                     login("exa", "C exact", uri: "https://shop.example.com"),
                     login("fav", "D exact favorite", uri: "https://shop.example.com", favorite: true),
                     login("pri", "E preferred sibling", uri: "https://mail.example.com", priority: "5")]
        let ranked = LoginMatchRanking.rank(items, services: ["https://shop.example.com/cart"], suffixes: suffixes)
        XCTAssertEqual(ranked.map(\.id), ["pri", "fav", "exa", "par", "sib"])
        XCTAssertEqual(ranked.first { $0.id == "par" }?.reason.displayedSavedHost, "example.com")
        XCTAssertNil(ranked.first { $0.id == "exa" }?.reason.displayedSavedHost)
        XCTAssertFalse(ranked.first { $0.id == "sib" }!.reason.isAutoSelectable)
        XCTAssertFalse(ranked.first { $0.id == "pri" }!.reason.isAutoSelectable, "Priority never makes a sibling automatic")
        XCTAssertTrue(ranked.first { $0.id == "par" }!.reason.isAutoSelectable)
    }

    func testOtherOrdersAndRecentUse() {
        let items = [login("a", "Alpha", uri: "https://mail.example.com"),
                     login("b", "Beta", uri: "https://shop.example.com"),
                     login("c", "Gamma", uri: "https://example.com", favorite: true)]
        let services = ["https://shop.example.com"]
        XCTAssertEqual(LoginMatchRanking.rank(items, services: services, order: .favoritesFirst, suffixes: suffixes).map(\.id), ["c", "b", "a"])
        XCTAssertEqual(LoginMatchRanking.rank(items, services: services, order: .name, suffixes: suffixes).map(\.id), ["a", "b", "c"])
        let recent = ["a": Date(timeIntervalSince1970: 2), "c": Date(timeIntervalSince1970: 1)]
        XCTAssertEqual(LoginMatchRanking.rank(items, services: services, order: .recentlyUsed, lastUsed: recent,
                                              suffixes: suffixes).map(\.id), ["a", "c", "b"])
    }

    func testRenamedPriorityFieldIsRead() {
        let item = VaultItem(id: "r", name: "R", isFavorite: false, isDeleted: false, creationDate: Date(), revisionDate: Date(),
                             content: .login(LoginContent(username: nil, password: nil, uris: [], totp: nil, notes: nil,
                                customFields: [CustomField(name: "Rank", value: "4", type: .text, linkedId: nil)])))
        XCTAssertEqual(LoginMatchRanking.priority(of: item), 0, "Not the default name")
        XCTAssertEqual(LoginMatchRanking.priority(of: item, fieldNames: ["Rank", LoginMatchRanking.defaultPriorityFieldName]), 4)
        var settings = FieldIntegrationSettings()
        settings.priority.fieldName = "Rank"
        XCTAssertEqual(LoginMatchRanking.priority(of: item, fieldNames: settings.readNames(.priority)), 4)
        settings.priority.isEnabled = false
        XCTAssertEqual(LoginMatchRanking.priority(of: item, fieldNames: settings.readNames(.priority)), 0, "Feature off")
    }

    func testIdentityIndexRebuildsWhenOrderOrPriorityNameChanges() async {
        let store = RecordingIdentityStore()
        let preferences = PreferenceBox()
        let sync = CredentialIdentitySync(store: store, order: { preferences.order },
                                          priorityFieldNames: { preferences.names })
        let item = VaultItem(id: "i", name: "I", isFavorite: true, isDeleted: false, creationDate: Date(), revisionDate: Date(),
                             content: .login(LoginContent(username: "u", password: "p",
                                uris: [LoginURI(uri: "https://shop.example.co.kr", matchType: nil)], totp: nil, notes: nil,
                                customFields: [CustomField(name: "Rank", value: "3", type: .text, linkedId: nil)])))
        await sync.replace(items: [item], expectedGeneration: await sync.currentGeneration())
        var records = await store.records
        XCTAssertEqual(records.first?.service, "https://shop.example.co.kr", "Origin, so the scheme is kept")
        XCTAssertEqual(records.first?.rank, 1)

        preferences.names = ["Rank"]
        await sync.preferencesChanged { return [item] }
        records = await store.records
        XCTAssertEqual(records.first?.rank, 7, "Renamed priority field")
        preferences.order = .name
        await sync.preferencesChanged { return [item] }
        records = await store.records
        XCTAssertEqual(records.first?.rank, 6, "Name order does not prefer favorites")
        let writes = await store.writes
        await sync.preferencesChanged { return [item] }
        let unchanged = await store.writes
        XCTAssertEqual(unchanged, writes, "No rebuild when nothing changed")
    }

    func testPriorityParsingAndIdentityRank() {
        XCTAssertEqual(LoginMatchRanking.priority(of: login("x", "X", uri: "https://a.com", priority: " 7 ")), 7)
        XCTAssertEqual(LoginMatchRanking.priority(of: login("x", "X", uri: "https://a.com", priority: "500")), 99)
        XCTAssertEqual(LoginMatchRanking.priority(of: login("x", "X", uri: "https://a.com", priority: "high")), 0)
        XCTAssertEqual(LoginMatchRanking.identityRank(for: login("x", "X", uri: "https://a.com", favorite: true, priority: "3")), 7)
    }
}

private actor RecordingIdentityStore: CredentialIdentityStore {
    private(set) var records: [CredentialIdentityRecord] = []
    private(set) var writes = 0
    func replace(_ identities: [CredentialIdentityRecord]) async throws {
        records = identities
        writes += 1
    }
}

private nonisolated final class PreferenceBox: @unchecked Sendable {
    private let lock = NSLock()
    private var storedOrder: LoginOrder = .bestMatch
    private var storedNames = [LoginMatchRanking.defaultPriorityFieldName]
    var order: LoginOrder {
        get { lock.withLock { storedOrder } }
        set { lock.withLock { storedOrder = newValue } }
    }
    var names: [String] {
        get { lock.withLock { storedNames } }
        set { lock.withLock { storedNames = newValue } }
    }
}
