import XCTest
@testable import Prizm

final class VaultMenuPolicyTests: XCTestCase {
    private func item(deleted: Bool = false, reprompt: Int = 0) -> VaultItem {
        VaultItem(id: "test", name: "Test", isFavorite: true, isDeleted: deleted,
                  creationDate: .now, revisionDate: .now,
                  content: .login(LoginContent(username: "user", password: "secret", uris: [],
                                                totp: nil, notes: nil, customFields: [])), reprompt: reprompt)
    }
    func testReadOnlyKeepsCopyAndRemovesMutations() {
        XCTAssertEqual(VaultMenuAction.available(item: item(), readOnly: true), [.username, .password, .showHistory])
    }
    func testRepromptKeepsPasswordCopyBehindVerification() {
        // The action stays listed; VaultBrowserView asks for the master password before it runs.
        XCTAssertTrue(VaultMenuAction.available(item: item(reprompt: 1), readOnly: false).contains(.password))
        XCTAssertTrue(VaultMenuAction.password.requiresVerification)
        XCTAssertTrue(VaultMenuAction.code.requiresVerification)
        XCTAssertTrue(VaultMenuAction.edit.requiresVerification)
        XCTAssertTrue(VaultMenuAction.duplicate.requiresVerification)
    }
    func testNonSecretActionsNeverAskForVerification() {
        for action in [VaultMenuAction.username, .website, .openWebsite, .favorite, .trash, .restore, .share] {
            XCTAssertFalse(action.requiresVerification, action.rawValue)
        }
    }
    func testWritableItemOffersDuplicateAfterEdit() {
        let actions = VaultMenuAction.available(item: item(), readOnly: false)
        XCTAssertEqual(actions, [.username, .password, .showHistory, .edit, .duplicate, .favorite, .changeIcon, .share, .trash])
    }
    func testTrashOffersOnlyRestoreWhenWritable() {
        XCTAssertEqual(VaultMenuAction.available(item: item(deleted: true), readOnly: false), [.restore])
        XCTAssertEqual(VaultMenuAction.available(item: item(deleted: true), readOnly: true), [])
    }
    func testLockedQuickAccessHasNoResultsAndOpenResultsAreBounded() {
        let items = Array(repeating: item(), count: 30)
        XCTAssertTrue(QuickAccessPolicy.results(items, unlocked: false).isEmpty)
        XCTAssertEqual(QuickAccessPolicy.results(items, unlocked: true).count, 20)
    }
    func testArrowKeysStayInsideResults() {
        XCTAssertEqual(QuickAccessPolicy.move(0, by: -1, count: 3), 0)
        XCTAssertEqual(QuickAccessPolicy.move(2, by: 1, count: 3), 2)
        XCTAssertEqual(QuickAccessPolicy.move(0, by: 1, count: 3), 1)
        XCTAssertEqual(QuickAccessPolicy.move(5, by: 1, count: 0), 0)
    }
    func testMenuShortcutsAreUnique() {
        let shortcuts = VaultMenuAction.allCases.compactMap(\.shortcut)
        XCTAssertEqual(Set(shortcuts).count, shortcuts.count)
    }
}

final class QuickAccessReturnHintTests: XCTestCase {
    func testTheHintNamesWhatReturnDoes() {
        XCTAssertEqual(QuickAccessPolicy.returnTitle(for: .password, reprompt: 0), "Copy password")
        XCTAssertEqual(QuickAccessPolicy.returnTitle(for: nil, reprompt: 0), "Open in Prizm",
                       "items without a password open instead")
        XCTAssertEqual(QuickAccessPolicy.returnTitle(for: .password, reprompt: 1), "Open in Prizm",
                       "re-prompt items open to verify instead of copying")
        XCTAssertEqual(QuickAccessPolicy.returnTitle(for: .username, reprompt: 1), "Copy username")
    }
}
