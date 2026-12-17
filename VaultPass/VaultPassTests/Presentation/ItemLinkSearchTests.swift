import XCTest
@testable import VaultPass

@MainActor
final class ItemLinkSearchTests: XCTestCase {
    private func login(_ id: String, _ name: String, deleted: Bool = false) -> VaultItem {
        VaultItem(id: id, name: name, isFavorite: false, isDeleted: deleted, creationDate: Date(), revisionDate: Date(),
                  content: .login(LoginContent(username: nil, password: nil, uris: [], totp: nil, notes: nil, customFields: [])),
                  reprompt: 0)
    }

    func testBlankQueryRendersNoCandidates() {
        let items = (0..<5_000).map { login("\($0)", "Login \($0)") }
        XCTAssertTrue(ItemLinkSearch.matches("  ", in: items, excluding: []).isEmpty)
    }

    func testMatchesAreBoundedAndSkipDeletedAndExcluded() {
        let items = [login("self", "Mail"), login("gone", "Mail", deleted: true)] + (0..<50).map { login("\($0)", "Mail \($0)") }
        let found = ItemLinkSearch.matches("mail", in: items, excluding: ["self"], loginsOnly: true)
        XCTAssertEqual(found.count, ItemLinkSearch.limit)
        XCTAssertFalse(found.contains { $0.id == "self" || $0.id == "gone" })
    }

    func testLinksKeepOrderDropDuplicatesAndMarkUnavailable() {
        let links = ItemLinkSearch.links(["b", "missing", "a", "b"], in: [login("a", "A"), login("b", "B")])
        XCTAssertEqual(links.map(\.id), ["b", "missing", "a"])
        XCTAssertEqual(links.map(\.title), ["B", nil, "A"])
    }
}
