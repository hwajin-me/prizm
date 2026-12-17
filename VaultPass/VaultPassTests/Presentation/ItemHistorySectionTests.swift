import XCTest
import SwiftUI
@testable import VaultPass

@MainActor
final class ItemHistorySectionTests: XCTestCase {
    private func login(history: Int) -> VaultItem {
        var content = LoginContent(username: "me", password: "now", uris: [], totp: nil, notes: nil, customFields: [])
        content.passwordHistory = (0..<history).map {
            PasswordHistoryEntry(password: "old\($0)", lastUsedDate: Date(timeIntervalSince1970: Double($0)))
        }
        return VaultItem(id: "login", name: "Login", isFavorite: false, isDeleted: false,
                         creationDate: Date(), revisionDate: Date(), content: .login(content))
    }

    private var note: VaultItem {
        VaultItem(id: "note", name: "Note", isFavorite: false, isDeleted: false, creationDate: Date(), revisionDate: Date(),
                  content: .secureNote(SecureNoteContent(notes: "n", customFields: [])))
    }

    func testSectionShowsForEveryItemWithChangeHistory() {
        XCTAssertTrue(ItemHistorySection.isVisible(item: note, hasChangeHistory: true))
        XCTAssertTrue(ItemHistorySection.isVisible(item: login(history: 0), hasChangeHistory: true))
    }

    func testPasswordHistoryAloneShowsTheSectionWithItsCount() {
        XCTAssertTrue(ItemHistorySection.isVisible(item: login(history: 3), hasChangeHistory: false))
        XCTAssertEqual(ItemHistorySection.passwordHistoryCount(login(history: 3)), 3)
        XCTAssertFalse(ItemHistorySection.isVisible(item: login(history: 0), hasChangeHistory: false))
        XCTAssertEqual(ItemHistorySection.passwordHistoryCount(note), 0)
    }

    func testRowsSayWhereEachHistoryIsKept() {
        XCTAssertEqual(ItemHistorySection.passwordHistorySubtitle, "Synced with your vault")
        XCTAssertEqual(ItemHistorySection.changeHistorySubtitle, "Stored on this Mac")
    }

    func testShowHistoryRequestIsTakenOnceByItsItem() {
        let commands = ItemHistoryCommands()
        commands.request(itemID: "a")
        XCTAssertFalse(commands.take(for: "b"))
        XCTAssertTrue(commands.take(for: "a"))
        XCTAssertFalse(commands.take(for: "a"))
    }

    func testShowHistoryIsOfferedEvenReadOnlyAndUsesCommandY() {
        XCTAssertTrue(VaultMenuAction.available(item: note, readOnly: true).contains(.showHistory))
        XCTAssertEqual(VaultMenuAction.showHistory.shortcut, KeyboardShortcut("y", modifiers: .command))
        XCTAssertNil(ItemPermissions(edit: false, viewSecrets: false).blockedReason(for: .showHistory))
    }

    func testEmptyStateStatesTheRealRetention() {
        XCTAssertEqual(ItemHistoryView.emptyDescription,
                       "No changes recorded on this Mac yet. Changes made here are kept for 365 days.")
        XCTAssertEqual(ItemHistoryRepositoryImpl.Limits.maxAge, ItemHistoryRetention.maxAge)
        XCTAssertEqual(ItemHistoryRepositoryImpl.Limits.changesPerItem, ItemHistoryRetention.changesPerItem)
    }
}
