import XCTest
@testable import VaultPass

/// The one policy behind menus, context menus, shortcuts, the toolbar, the Codes list, the menu
/// bar panel and the detail pane for items in organization collections.
@MainActor
final class ItemPermissionsTests: XCTestCase {

    private func login(_ id: String = "1", org: String? = "org", collections: [String] = ["c"],
                       history: [PasswordHistoryEntry] = []) -> VaultItem {
        var content = LoginContent(username: "user", password: "pw", uris: [], totp: "JBSWY3DPEHPK3PXP",
                                   notes: nil, customFields: [])
        content.passwordHistory = history
        return VaultItem(id: id, name: "Item \(id)", isFavorite: false, isDeleted: false, creationDate: .now,
                         revisionDate: .now, content: .login(content), organizationId: org, collectionIds: collections)
    }

    func testPersonalItemsAreUnrestricted() {
        let permissions = ItemPermissions(item: login(org: nil, collections: []), collections: [])
        XCTAssertEqual(permissions, .full)
        for action in VaultMenuAction.allCases { XCTAssertNil(permissions.blockedReason(for: action)) }
    }

    func testReadOnlyCollectionBlocksChangesButNotCopyOrFavorite() {
        let collection = OrgCollection(id: "c", organizationId: "org", name: "Team", readOnly: true)
        let permissions = ItemPermissions(item: login(), collections: [collection])
        XCTAssertFalse(permissions.edit)
        XCTAssertTrue(permissions.viewSecrets)
        XCTAssertEqual(permissions.blockedReason(for: .edit), ItemPermissions.readOnlyReason)
        XCTAssertEqual(permissions.blockedReason(for: .share), ItemPermissions.readOnlyReason)
        XCTAssertEqual(permissions.blockedReason(for: .trash), ItemPermissions.readOnlyReason)
        XCTAssertNil(permissions.blockedReason(for: .password))
        XCTAssertNil(permissions.blockedReason(for: .favorite), "favorite is a personal setting")
        XCTAssertFalse(permissions.canRestorePassword)
    }

    func testHiddenPasswordsBlockSecretsAndTheEditor() {
        let collection = OrgCollection(id: "c", organizationId: "org", name: "Team", hidePasswords: true)
        let permissions = ItemPermissions(item: login(), collections: [collection])
        XCTAssertFalse(permissions.viewSecrets)
        for action in [VaultMenuAction.password, .code, .duplicate, .edit] {
            XCTAssertEqual(permissions.blockedReason(for: action), ItemPermissions.hiddenSecretsReason, "\(action)")
        }
        XCTAssertNil(permissions.blockedReason(for: .username))
        XCTAssertNil(permissions.blockedReason(for: .share))
        XCTAssertFalse(permissions.canRestorePassword)
    }

    func testOneWritableCollectionIsEnough() {
        let readOnly = OrgCollection(id: "c", organizationId: "org", name: "A", readOnly: true)
        let writable = OrgCollection(id: "d", organizationId: "org", name: "B")
        let permissions = ItemPermissions(item: login(collections: ["c", "d"]), collections: [readOnly, writable])
        XCTAssertEqual(permissions, .full)
    }

    func testRowsCarryPermissionsComputedOnce() {
        let collection = OrgCollection(id: "c", organizationId: "org", name: "Team", readOnly: true)
        let rows = ItemListBuilder.sections(for: [login("1"), login("2", org: nil, collections: [])],
                                            collections: [collection]).flatMap(\.rows)
        XCTAssertEqual(rows.first { $0.id == "1" }?.permissions.edit, false)
        XCTAssertEqual(rows.first { $0.id == "2" }?.permissions, .full)
    }

    func testPasswordHistoryIsNewestFirstWithReadableLabels() {
        let old = PasswordHistoryEntry(password: "old", lastUsedDate: Date(timeIntervalSince1970: 1_000))
        let new = PasswordHistoryEntry(password: "new", lastUsedDate: Date(timeIntervalSince1970: 2_000))
        XCTAssertEqual(PasswordHistoryList.sorted([old, new]).map(\.password), ["new", "old"])
        XCTAssertTrue(PasswordHistoryList.label(for: new.lastUsedDate).hasPrefix("Used until "))
        XCTAssertEqual(PasswordHistoryList.summary(count: 1), "1 earlier password")
        XCTAssertEqual(PasswordHistoryList.summary(count: 3), "3 earlier passwords")
    }

    func testRestorePasswordFillsTheDraftWithoutSaving() {
        let item = login(org: nil, collections: [])
        let repository = MockVaultRepository()
        let model = ItemEditViewModel(item: item, useCase: EditVaultItemUseCaseImpl(repository: repository))
        model.restorePassword("earlier")
        guard case .login(let draft) = model.draft.content else { return XCTFail("expected a login draft") }
        XCTAssertEqual(draft.password, "earlier")
        XCTAssertNotNil(model.draftNotice)
        XCTAssertFalse(model.isSaving, "restoring never starts a save")
    }

    func testRestorePasswordIgnoresOtherItemTypes() {
        let item = VaultItem(id: "n", name: "Note", isFavorite: false, isDeleted: false, creationDate: .now,
                             revisionDate: .now, content: .secureNote(SecureNoteContent(notes: "x", customFields: [])))
        let model = ItemEditViewModel(item: item, useCase: EditVaultItemUseCaseImpl(repository: MockVaultRepository()))
        let before = model.draft
        model.restorePassword("earlier")
        XCTAssertEqual(model.draft, before)
        XCTAssertNil(model.draftNotice)
    }
}
