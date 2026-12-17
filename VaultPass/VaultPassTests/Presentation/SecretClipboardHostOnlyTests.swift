import XCTest
import AppKit
@testable import VaultPass

/// Secrets never leave this Mac through Universal Clipboard, stay concealed from clipboard
/// managers, and are cleared only while still ours. Unrun when written (no build allowed).
@MainActor
final class SecretClipboardHostOnlyTests: XCTestCase {
    func testCopyIsCurrentHostOnlyAndConcealed() {
        let board = FakeSecretPasteboard()
        let owner = SecretClipboard(pasteboard: board, policy: SecretClipboardPolicy(clearsAutomatically: true))
        owner.copy("hunter2")
        XCTAssertEqual(board.preparedOptions, [.currentHostOnly], "Universal Clipboard must not receive secrets")
        XCTAssertEqual(board.clearCalls, 0, "clearContents() would allow Handoff; prepareForNewContents is used instead")
        XCTAssertEqual(board.strings[.string], "hunter2")
        XCTAssertEqual(board.strings[NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")], "")
    }

    func testCurrentHostOnlyEvenWhenClearingIsOff() {
        let board = FakeSecretPasteboard()
        let owner = SecretClipboard(pasteboard: board, policy: SecretClipboardPolicy(clearsAutomatically: false))
        owner.copy("hunter2")
        XCTAssertEqual(board.preparedOptions, [.currentHostOnly])
    }

    func testClearRemovesOnlyOurOwnCopy() {
        let board = FakeSecretPasteboard()
        let owner = SecretClipboard(pasteboard: board, policy: SecretClipboardPolicy(clearsAutomatically: true))
        owner.copy("hunter2")
        owner.clear()
        XCTAssertEqual(board.clearCalls, 1)

        owner.copy("again")
        board.simulateOtherAppCopy()
        owner.clear()
        XCTAssertEqual(board.clearCalls, 1, "Something copied later by the user is never removed")
    }

    func testRealPasteboardKeepsOwnershipCheck() {
        let board = NSPasteboard.withUniqueName()
        defer { board.releaseGlobally() }
        let owner = SecretClipboard(pasteboard: board, policy: SecretClipboardPolicy(clearsAutomatically: true))
        owner.copy("hunter2")
        XCTAssertEqual(board.string(forType: .string), "hunter2")
        owner.clear()
        XCTAssertNil(board.string(forType: .string))
    }
}

@MainActor
private final class FakeSecretPasteboard: SecretPasteboardWriting {
    private(set) var changeCount = 0
    private(set) var preparedOptions: [NSPasteboard.ContentsOptions] = []
    private(set) var clearCalls = 0
    private(set) var strings: [NSPasteboard.PasteboardType: String] = [:]

    func prepareForNewContents(with options: NSPasteboard.ContentsOptions) -> Int {
        preparedOptions.append(options)
        strings = [:]
        changeCount += 1
        return changeCount
    }

    func clearContents() -> Int {
        clearCalls += 1
        strings = [:]
        changeCount += 1
        return changeCount
    }

    func setString(_ string: String, forType dataType: NSPasteboard.PasteboardType) -> Bool {
        strings[dataType] = string
        return true
    }

    func simulateOtherAppCopy() {
        strings = [.string: "user text"]
        changeCount += 1
    }
}
