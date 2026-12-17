import XCTest
@testable import VaultPass

@MainActor
final class AccountNamingTests: XCTestCase {
    func testForgetRemovesNamesAndPreservesSharedHostUntilLastAccountLeaves() {
        let suite = "AccountNamingTests.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        let first = AccountSummary(id: "one", email: "a@example.com", name: nil, serverHost: "home.example")
        let second = AccountSummary(id: "two", email: "b@example.com", name: nil, serverHost: "home.example")
        let model = AccountSwitcherModel(namingDefaults: defaults)
        model.update(accounts: [first, second], activeID: first.id, isAddingAccount: false)
        model.rename(first, accountName: "Personal", serverName: "Home")
        model.forget(first)
        XCTAssertTrue(defaults.dictionary(forKey: "localAccountDisplayNames")!.isEmpty)
        XCTAssertEqual(model.accounts.first?.serverDisplayName, "Home")
        model.update(accounts: [], activeID: nil, isAddingAccount: false)
        XCTAssertTrue(defaults.dictionary(forKey: "localServerDisplayNames")!.isEmpty)
        model.update(accounts: [first], activeID: first.id, isAddingAccount: false)
        XCTAssertEqual(model.active?.displayName, first.email)
        XCTAssertEqual(model.active?.serverDisplayName, first.serverHost)
    }

    func testNamesPersistAndRefreshWithoutChangingIdentity() {
        let suite = "AccountNamingTests.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        let account = AccountSummary(id: "one", email: "a@example.com", name: "Profile", serverHost: "vault.example.com")
        let model = AccountSwitcherModel(namingDefaults: defaults)
        model.update(accounts: [account], activeID: account.id, isAddingAccount: false)
        model.rename(account, accountName: "  Home User  ", serverName: " Home Vaultwarden ")
        let restored = AccountSwitcherModel(namingDefaults: defaults)
        restored.update(accounts: [account], activeID: account.id, isAddingAccount: false)
        XCTAssertEqual(restored.active?.displayName, "Home User")
        XCTAssertEqual(restored.active?.initials, "HU")
        XCTAssertEqual(restored.active?.serverDisplayName, "Home Vaultwarden")
        XCTAssertEqual(restored.active?.email, account.email)
        XCTAssertEqual(restored.active?.serverHost, account.serverHost)
        restored.rename(account, accountName: " \n", serverName: "")
        XCTAssertEqual(restored.active?.displayName, "Profile")
        XCTAssertEqual(restored.active?.serverDisplayName, account.serverHost)
    }

    func testServerNameSharedWhileAccountNamesAreIsolated() {
        let suite = "AccountNamingTests.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        let first = AccountSummary(id: "one", email: "a@example.com", name: nil, serverHost: "home.example")
        let second = AccountSummary(id: "two", email: "b@example.com", name: nil, serverHost: "home.example")
        let remote = AccountSummary(id: "one", email: "a@example.com", name: nil, serverHost: "work.example")
        let model = AccountSwitcherModel(namingDefaults: defaults)
        model.update(accounts: [first, second, remote], activeID: nil, isAddingAccount: false)
        model.rename(first, accountName: "Personal", serverName: "Home")
        XCTAssertEqual(model.accounts.map(\.displayName), ["Personal", second.email, remote.email])
        XCTAssertEqual(model.accounts.map(\.serverDisplayName), ["Home", "Home", remote.serverHost])
    }
}
