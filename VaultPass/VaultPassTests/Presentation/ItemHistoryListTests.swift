import XCTest
@testable import VaultPass

/// Change History merging and grouping, and restoring an earlier value into the editor draft.
final class ItemHistoryListTests: XCTestCase {

    private func change(_ key: String, _ old: String?, at seconds: TimeInterval, concealed: Bool = false,
                        source: ItemFieldChange.Source = .thisMac) -> ItemFieldChange {
        ItemFieldChange(id: UUID(), itemID: "i", fieldKey: key, label: key, oldValue: old, change: .changed,
                        concealed: concealed, date: Date(timeIntervalSince1970: seconds), source: source, truncated: false)
    }

    func testSyncedPasswordHistoryIsMergedWithoutDuplicates() {
        let changes = [change("login.password", "old1", at: 200_000, concealed: true), change("notes", "n", at: 100_000)]
        let history = [PasswordHistoryEntry(password: "old1", lastUsedDate: Date(timeIntervalSince1970: 199_000)),
                       PasswordHistoryEntry(password: "old0", lastUsedDate: Date(timeIntervalSince1970: 50_000))]
        let rows = ItemHistoryList.rows(changes: changes, passwordHistory: history)
        XCTAssertEqual(rows.map(\.value), ["old1", "n", "old0"], "newest first, the repeated password once")
        XCTAssertTrue(rows.last?.concealed == true)
        XCTAssertEqual(rows.last?.source, "Password history (synced)")
    }

    func testFilterAndDayGrouping() {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "UTC")!
        let rows = ItemHistoryList.rows(changes: [change("login.password", "a", at: 90_000, concealed: true),
                                                  change("notes", "b", at: 87_000),
                                                  change("notes", "c", at: 1_000)], passwordHistory: [])
        let all = ItemHistoryList.groups(rows, filter: .all, calendar: calendar)
        XCTAssertEqual(all.map { $0.rows.count }, [2, 1], "two on day two, one on day one")
        XCTAssertEqual(ItemHistoryList.groups(rows, filter: .passwords, calendar: calendar).flatMap(\.rows).map(\.value), ["a"])
        XCTAssertEqual(ItemHistoryList.groups(rows, filter: .fields, calendar: calendar).flatMap(\.rows).map(\.value), ["b", "c"])
    }

    private func loginDraft() -> DraftVaultItem {
        let item = VaultItem(id: "l", name: "Login", isFavorite: false, isDeleted: false, creationDate: .now, revisionDate: .now,
                             content: .login(LoginContent(username: "u", password: "p", uris: [LoginURI(uri: "https://a.example", matchType: nil)],
                                                          totp: nil, notes: nil,
                                                          customFields: [CustomField(name: "PIN", value: "1", type: .hidden, linkedId: nil),
                                                                         CustomField(name: "PIN", value: "2", type: .hidden, linkedId: nil)])))
        return DraftVaultItem(item)
    }

    func testRestoreWritesKnownFields() {
        var draft = loginDraft()
        XCTAssertTrue(DraftFieldRestore.apply(key: "login.username", value: "old-user", to: &draft))
        XCTAssertTrue(DraftFieldRestore.apply(key: "uri.0", value: "https://b.example", to: &draft))
        XCTAssertTrue(DraftFieldRestore.apply(key: "field:PIN#1", value: "9", to: &draft))
        XCTAssertTrue(DraftFieldRestore.apply(key: "name", value: "Old Name", to: &draft))
        guard case .login(let login) = draft.content else { return XCTFail("expected a login") }
        XCTAssertEqual(login.username, "old-user")
        XCTAssertEqual(login.uris.first?.uri, "https://b.example")
        XCTAssertEqual(login.customFields.map(\.value), ["1", "9"], "only the second PIN changes")
        XCTAssertEqual(draft.name, "Old Name")
    }

    func testRestoreRefusesFieldsTheItemDoesNotHave() {
        var draft = loginDraft()
        let before = draft
        XCTAssertFalse(DraftFieldRestore.apply(key: "card.number", value: "4111", to: &draft))
        XCTAssertFalse(DraftFieldRestore.apply(key: "field:PIN#5", value: "x", to: &draft))
        XCTAssertFalse(DraftFieldRestore.apply(key: "field:broken", value: "x", to: &draft))
        XCTAssertEqual(draft, before)
    }
}
