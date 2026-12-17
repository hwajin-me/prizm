import XCTest
@testable import VaultPass

/// Work/personal vault contexts: rule matching, resolution precedence, ranking, storage and
/// the per-window choice. In-memory defaults and an inline suffix list only.
@MainActor
final class VaultContextTests: XCTestCase {

    private nonisolated static let list = """
    // ===BEGIN ICANN DOMAINS===
    com
    uk
    co.uk
    io
    // ===END ICANN DOMAINS===
    // ===BEGIN PRIVATE DOMAINS===
    github.io
    // ===END PRIVATE DOMAINS===
    """
    private let suffixes = PublicSuffixList(loader: { VaultContextTests.list })

    private let work = VaultContext(id: "work", name: "Work", sources: [.account(id: "acct-work")])
    private let personal = VaultContext(id: "personal", name: "Personal", symbol: "house",
                                        sources: [.personalVault(accountID: "acct-home")])

    private func configuration(rules: [(String, String)] = [], defaultID: String? = nil) -> VaultContextConfiguration {
        VaultContextConfiguration(contexts: [work, personal],
                                  rules: rules.map { VaultContextRule(pattern: $0.0, contextID: $0.1) },
                                  defaultContextID: defaultID)
    }

    private func resolver(_ configuration: VaultContextConfiguration) -> VaultContextResolver {
        VaultContextResolver(configuration: configuration, suffixes: suffixes)
    }

    private func item(_ id: String, org: String? = nil) -> VaultItem {
        VaultItem(id: id, name: id, isFavorite: false, isDeleted: false, creationDate: .distantPast,
                  revisionDate: .distantPast,
                  content: .login(LoginContent(username: nil, password: nil, uris: [], totp: nil, notes: nil, customFields: [])),
                  organizationId: org)
    }

    // MARK: - Patterns

    func testPatternsParseHostsWildcardsAndPastedURLs() {
        XCTAssertEqual(VaultContextRule.parse("Company.COM"), .host("company.com"))
        XCTAssertEqual(VaultContextRule.parse(" *.company.com "), .domainSuffix("company.com"))
        XCTAssertEqual(VaultContextRule.parse("https://intranet.company.com/login?x=1"), .host("intranet.company.com"))
        for bad in ["", "*", "*.", "company.*", "comp any.com", "user@company.com", "company.com/path"] {
            XCTAssertNil(VaultContextRule.parse(bad), bad)
        }
    }

    func testWildcardsOverPublicSuffixesAreRefused() {
        for pattern in ["*.com", "*.co.uk", "*.github.io"] {
            let config = configuration(rules: [(pattern, "work")])
            XCTAssertThrowsError(try config.validate(suffixes: suffixes), pattern) { error in
                XCTAssertEqual(error as? VaultContextError, .publicSuffixPattern(pattern))
            }
        }
        XCTAssertNoThrow(try configuration(rules: [("*.company.co.uk", "work"), ("company.com", "work")]).validate(suffixes: suffixes))
    }

    func testAPublicSuffixRuleWrittenElsewhereNeverMatches() {
        // Bypasses `validate`, as another process or an older list could.
        let r = resolver(configuration(rules: [("*.co.uk", "work")]))
        XCTAssertNil(r.context(forHost: "shop.example.co.uk"))
    }

    // MARK: - Matching and precedence

    func testWildcardCoversTheDomainAndSubdomainsOnly() {
        let r = resolver(configuration(rules: [("*.company.com", "work")]))
        XCTAssertEqual(r.context(forHost: "company.com")?.id, "work")
        XCTAssertEqual(r.context(forHost: "a.b.company.com")?.id, "work")
        XCTAssertEqual(r.context(forHost: "https://mail.company.com/inbox")?.id, "work")
        XCTAssertNil(r.context(forHost: "evilcompany.com"))
        XCTAssertNil(r.context(forHost: "company.com.evil.io"))
    }

    func testExactHostRuleMatchesThatHostOnly() {
        let r = resolver(configuration(rules: [("company.com", "work")]))
        XCTAssertEqual(r.context(forHost: "company.com")?.id, "work")
        XCTAssertNil(r.context(forHost: "www.company.com"))
    }

    func testMostSpecificRuleWins() {
        let rules = [("*.company.com", "work"), ("*.home.company.com", "personal"), ("vpn.home.company.com", "work")]
        let r = resolver(configuration(rules: rules))
        XCTAssertEqual(r.context(forHost: "mail.company.com")?.id, "work")
        XCTAssertEqual(r.context(forHost: "nas.home.company.com")?.id, "personal", "longer domain")
        XCTAssertEqual(r.context(forHost: "vpn.home.company.com")?.id, "work", "exact host beats wildcards")
    }

    func testEqualRulesKeepTheListedOrder() {
        let r = resolver(configuration(rules: [("*.company.com", "personal"), ("*.company.com", "work")]))
        XCTAssertEqual(r.context(forHost: "company.com")?.id, "personal")
    }

    func testWindowChoiceThenRuleThenDefault() {
        let r = resolver(configuration(rules: [("*.company.com", "work")], defaultID: "personal"))
        XCTAssertEqual(r.context(forHost: "company.com", windowChoice: .context(id: "personal"))?.id, "personal")
        XCTAssertNil(r.context(forHost: "company.com", windowChoice: .noContext))
        XCTAssertEqual(r.context(forHost: "company.com")?.id, "work")
        XCTAssertEqual(r.context(forHost: "news.example.io")?.id, "personal", "default")
        XCTAssertEqual(r.context(forHost: nil)?.id, "personal")
        XCTAssertEqual(r.context(forHost: "company.com", windowChoice: .context(id: "deleted"))?.id, "work",
                       "a deleted window choice falls back to the rules")
    }

    func testNoDefaultAndNoRuleMeansNoContext() {
        XCTAssertNil(resolver(configuration()).context(forHost: "company.com"))
        XCTAssertNil(resolver(VaultContextConfiguration()).context(forHost: "company.com"))
    }

    // MARK: - Ranking

    func testSourcesMatchAccountsPersonalVaultsAndOrganizations() {
        let personalItem = item("p")
        let orgItem = item("o", org: "org-1")
        XCTAssertTrue(VaultSource.account(id: "a").contains(personalItem, accountID: "a"))
        XCTAssertTrue(VaultSource.account(id: "a").contains(orgItem, accountID: "a"))
        XCTAssertFalse(VaultSource.account(id: "a").contains(personalItem, accountID: "b"))
        XCTAssertTrue(VaultSource.personalVault(accountID: "a").contains(personalItem, accountID: "a"))
        XCTAssertFalse(VaultSource.personalVault(accountID: "a").contains(orgItem, accountID: "a"))
        XCTAssertTrue(VaultSource.organization(accountID: "a", organizationID: "org-1").contains(orgItem, accountID: "a"))
        XCTAssertFalse(VaultSource.organization(accountID: "a", organizationID: "org-2").contains(orgItem, accountID: "a"))
    }

    func testContextItemsComeFirstInTheirOriginalOrder() {
        let items = [item("p1"), item("o1", org: "corp"), item("p2"), item("o2", org: "corp")]
        let corp = VaultContext(name: "Work", sources: [.organization(accountID: "a", organizationID: "corp")])
        XCTAssertEqual(VaultContextRanking.ranking(items, context: corp, accountID: "a").map(\.id), ["o1", "o2", "p1", "p2"])

        var only = corp
        only.onlyThisContext = true
        XCTAssertEqual(VaultContextRanking.ranking(items, context: only, accountID: "a").map(\.id), ["o1", "o2"])
    }

    #if os(macOS) // Quick Access and this settings screen are Mac only.
    func testNothingChangesWithoutAContextOrAccount() {
        let items = [item("p1"), item("o1", org: "corp")]
        let corp = VaultContext(name: "Work", sources: [.organization(accountID: "a", organizationID: "corp")], onlyThisContext: true)
        XCTAssertEqual(VaultContextRanking.ranking(items, context: nil, accountID: "a").map(\.id), ["p1", "o1"])
        XCTAssertEqual(VaultContextRanking.ranking(items, context: corp, accountID: nil).map(\.id), ["p1", "o1"])
        XCTAssertEqual(VaultContextRanking.ranking(items, context: VaultContext(name: "Empty"), accountID: "a").map(\.id),
                       ["p1", "o1"])
        XCTAssertEqual(QuickAccessPolicy.contextOrdered(items, configuration: VaultContextConfiguration(), accountID: "a")
                        .map(\.id), ["p1", "o1"])
    }
    #endif

    func testAutoFillPickerPutsTheContextFirstAfterPasskeys() {
        func login(_ id: String, org: String?) -> VaultItem {
            VaultItem(id: id, name: id, isFavorite: false, isDeleted: false, creationDate: .distantPast,
                      revisionDate: .distantPast,
                      content: .login(LoginContent(username: "u", password: "p",
                                                   uris: [LoginURI(uri: "https://company.com", matchType: nil)],
                                                   totp: nil, notes: nil, customFields: [])),
                      organizationId: org)
        }
        let items = [login("a-personal", org: nil), login("b-work", org: "corp")]
        var query = CredentialPickerQuery(services: ["https://company.com"])
        XCTAssertEqual(query.ranked(items).map(\.id), ["a-personal", "b-work"], "unchanged without a context")
        query.vaultContext = VaultContext(name: "Work", sources: [.organization(accountID: "acct", organizationID: "corp")])
        query.accountID = "acct"
        XCTAssertEqual(query.ranked(items).map(\.id), ["b-work", "a-personal"])
    }

    #if os(macOS) // Quick Access and this settings screen are Mac only.
    func testQuickAccessUsesTheDefaultContext() {
        let items = [item("p1"), item("w1", org: "corp")]
        let config = VaultContextConfiguration(
            contexts: [VaultContext(id: "w", name: "Work", sources: [.organization(accountID: "acct", organizationID: "corp")])],
            defaultContextID: "w")
        XCTAssertEqual(QuickAccessPolicy.contextOrdered(items, configuration: config, accountID: "acct").map(\.id),
                       ["w1", "p1"])
        XCTAssertEqual(QuickAccessPolicy.contextOrdered(items, configuration: config, accountID: "other").map(\.id),
                       ["p1", "w1"], "another account's vault: nothing belongs to the context")
    }
    #endif

    // MARK: - Store

    func testStoreRoundTripsAndRefusesInvalidChanges() throws {
        let store = VaultContextStore(defaults: InMemoryDefaults())
        XCTAssertEqual(try store.load(), VaultContextConfiguration())
        let saved = configuration(rules: [("*.company.com", "work")], defaultID: "personal")
        try store.save(saved, suffixes: suffixes)
        XCTAssertEqual(try store.load(), saved)
        XCTAssertEqual(store.contexts().map(\.name), ["Work", "Personal"])

        XCTAssertThrowsError(try store.save(configuration(rules: [("*.com", "work")]), suffixes: suffixes))
        XCTAssertEqual(try store.load(), saved, "a refused change keeps the saved one")
    }

    func testUnreadableDataMeansNoContextsForExtensions() {
        let defaults = InMemoryDefaults()
        defaults.set(Data("not json".utf8), forKey: VaultContextStore.key)
        let store = VaultContextStore(defaults: defaults)
        XCTAssertThrowsError(try store.load())
        XCTAssertEqual(store.configuration(), VaultContextConfiguration())

        defaults.set(Data(count: VaultContextStore.maximumBytes + 1), forKey: VaultContextStore.key)
        XCTAssertThrowsError(try store.load()) { XCTAssertEqual($0 as? VaultContextError, .tooLarge) }
    }

    func testLoadDropsRulesForMissingContexts() throws {
        let defaults = InMemoryDefaults()
        let config = configuration(rules: [("company.com", "gone"), ("home.io", "personal")], defaultID: "gone")
        defaults.set(try JSONEncoder().encode(config), forKey: VaultContextStore.key)
        let loaded = try VaultContextStore(defaults: defaults).load()
        XCTAssertEqual(loaded.rules.map(\.pattern), ["home.io"])
        XCTAssertNil(loaded.defaultContextID)
    }

    func testStoreWithoutDefaultsCannotSave() {
        XCTAssertThrowsError(try VaultContextStore(defaults: nil).save(configuration(), suffixes: suffixes)) {
            XCTAssertEqual($0 as? VaultContextError, .storeUnavailable)
        }
    }

    // MARK: - Window choices

    func testWindowChoicesAreKeptPerWindowAndBounded() {
        let choices = VaultContextWindowChoices()
        XCTAssertEqual(choices.choice(forWindow: "w1"), .automatic)
        choices.setChoice(.context(id: "work"), forWindow: "w1")
        choices.setChoice(.noContext, forWindow: "w2")
        XCTAssertEqual(choices.choice(forWindow: "w1"), .context(id: "work"))
        XCTAssertEqual(choices.choice(forWindow: "w2"), .noContext)
        choices.removeWindow("w1")
        XCTAssertEqual(choices.choice(forWindow: "w1"), .automatic)

        for index in 0...VaultContextWindowChoices.capacity { choices.setChoice(.noContext, forWindow: "n\(index)") }
        XCTAssertEqual(choices.choice(forWindow: "w2"), .automatic, "oldest dropped first")
        XCTAssertEqual(choices.choice(forWindow: "n\(VaultContextWindowChoices.capacity)"), .noContext)
    }

    // MARK: - Settings model

    #if os(macOS) // Quick Access and this settings screen are Mac only.
    func testSettingsModelAddsRenamesAndDeletesContexts() async {
        let store = VaultContextStore(defaults: InMemoryDefaults())
        let model = VaultContextsSettingsModel(store: store, suffixes: suffixes, organizations: { [] })
        await model.reload()

        let workID = model.addContext()
        let personalID = model.addContext()
        XCTAssertEqual(model.configuration.contexts.map(\.name), ["Work", "Personal"])
        guard let workID, let personalID else { return XCTFail("contexts not added") }

        model.rename(personalID, to: "work")
        XCTAssertEqual(model.errorMessage, VaultContextError.duplicateName("work").localizedDescription)
        XCTAssertEqual(model.context(personalID)?.name, "Personal")

        XCTAssertFalse(model.addRule(pattern: "*.co.uk", contextID: workID))
        XCTAssertTrue(model.addRule(pattern: "*.company.com", contextID: workID))
        model.setDefault(workID)
        model.setSource(.account(id: "acct"), included: true, in: workID)
        XCTAssertEqual(model.contextName(forSite: "mail.company.com"), "Work")

        model.deleteContext(workID)
        XCTAssertTrue(model.configuration.rules.isEmpty)
        XCTAssertNil(model.configuration.defaultContextID)
        XCTAssertEqual(try store.load(), model.configuration, "every change is saved")
    }
    #endif
}
