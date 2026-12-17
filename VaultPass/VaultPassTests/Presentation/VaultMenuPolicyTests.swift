import XCTest
import SwiftUI
@testable import VaultPass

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
    func testOpenAndFillFollowsOpenWebsiteForFillableLogins() {
        func site(reprompt: Int = 0) -> VaultItem {
            VaultItem(id: "site", name: "Site", isFavorite: false, isDeleted: false, creationDate: .now, revisionDate: .now,
                      content: .login(LoginContent(username: "user", password: "secret", uris: [.init(uri: "https://shop.test", matchType: nil)],
                                                    totp: nil, notes: nil, customFields: [])), reprompt: reprompt)
        }
        XCTAssertEqual(Array(VaultMenuAction.available(item: site(), readOnly: true).prefix(2)), [.openWebsite, .openAndFill])
        XCTAssertFalse(VaultMenuAction.available(item: site(reprompt: 1), readOnly: true).contains(.openAndFill),
                       "A reprompt login is never filled without the master password")
        XCTAssertFalse(VaultMenuAction.openAndFill.requiresVerification)
    }

    func testNonSecretActionsNeverAskForVerification() {
        for action in [VaultMenuAction.username, .website, .openWebsite, .favorite, .trash, .restore, .share] {
            XCTAssertFalse(action.requiresVerification, action.rawValue)
        }
    }
    func testWritableItemOffersDuplicateAfterEdit() {
        let actions = VaultMenuAction.available(item: item(), readOnly: false)
        XCTAssertEqual(actions, [.username, .password, .showHistory, .edit, .duplicate, .favorite, .changeIcon, .share, .archive, .trash])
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

    /// The conventional Mac keys for what used to be reachable only from context menus.
    func testConventionalShortcuts() {
        XCTAssertEqual(VaultMenuAction.trash.shortcut, KeyboardShortcut(.delete, modifiers: .command), "⌘⌫ as in Finder")
        XCTAssertEqual(VaultMenuAction.duplicate.shortcut, KeyboardShortcut("d", modifiers: .command))
        XCTAssertEqual(VaultMenuAction.username.shortcut, KeyboardShortcut("c", modifiers: [.command, .shift]))
        XCTAssertEqual(VaultMenuAction.password.shortcut, KeyboardShortcut("c", modifiers: [.command, .option]))
        XCTAssertNil(VaultMenuAction.restore.shortcut)
    }
}

/// File › Rename… / Delete… act on the sidebar's selected folder or collection.
@MainActor
final class SidebarEditTargetTests: XCTestCase {
    private let folders = [Folder(id: "f", name: "Work/Clients")]
    private func collection(manage: Bool) -> OrgCollection {
        OrgCollection(id: "c", organizationId: "o", name: "Team", manage: manage)
    }
    private func resolve(_ selection: SidebarSelection?, role: OrgRole = .user, manage: Bool = false,
                         readOnly: Bool = false) -> SidebarEditTarget? {
        SidebarEditTarget.resolve(selection: selection, folders: folders,
                                  organizations: [Organization(id: "o", name: "Org", role: role)],
                                  collections: [collection(manage: manage)], readOnly: readOnly)
    }

    func testFolderFollowsVaultWriteAccess() {
        XCTAssertEqual(resolve(.folder("f")), SidebarEditTarget(kind: .folder, id: "f", organizationId: nil,
                                                                 canRename: true, canDelete: true))
        XCTAssertEqual(resolve(.folder("f"), readOnly: true)?.canRename, false)
        XCTAssertEqual(resolve(.folder("f"))?.noun, "Folder")
    }

    func testCollectionFollowsPerCollectionRights() {
        XCTAssertEqual(resolve(.collection("c"), manage: false)?.canRename, false)
        XCTAssertEqual(resolve(.collection("c"), manage: true)?.canRename, true)
        XCTAssertEqual(resolve(.collection("c"), manage: true)?.canDelete, false, "deletion limited by default")
        XCTAssertEqual(resolve(.collection("c"), role: .admin)?.canDelete, true)
        XCTAssertEqual(resolve(.collection("c"), role: .admin, readOnly: true)?.canRename, false)
        XCTAssertEqual(resolve(.collection("c"))?.noun, "Collection")
    }

    func testNothingElseIsATarget() {
        XCTAssertNil(resolve(.allItems))
        XCTAssertNil(resolve(nil))
        XCTAssertNil(resolve(.folder("gone")), "a folder deleted since is not renamed")
    }
}

final class URIMatchLabelTests: XCTestCase {
    func testDetailNamesTheRuleTheEditorSet() {
        XCTAssertEqual(URIMatchLabel.detail(.startsWith), "Match: Starts With")
        XCTAssertEqual(URIMatchLabel.detail(.never), "Match: Never (not offered by AutoFill)")
    }
}

final class QuickAccessReturnHintTests: XCTestCase {
    func testTheHintNamesWhatReturnDoes() {
        XCTAssertEqual(QuickAccessPolicy.returnTitle(for: .password, reprompt: 0), "Copy password")
        XCTAssertEqual(QuickAccessPolicy.returnTitle(for: nil, reprompt: 0), "Open in VaultPass",
                       "items without a password open instead")
        XCTAssertEqual(QuickAccessPolicy.returnTitle(for: .password, reprompt: 1), "Open in VaultPass",
                       "re-prompt items open to verify instead of copying")
        XCTAssertEqual(QuickAccessPolicy.returnTitle(for: .username, reprompt: 1), "Copy username")
    }
}
