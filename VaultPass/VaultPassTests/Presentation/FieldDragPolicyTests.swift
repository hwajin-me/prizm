import XCTest
@testable import VaultPass

/// Which detail values may be dragged into other apps, and how items drag from the list.
final class FieldDragPolicyTests: XCTestCase {

    private func payload(_ value: String? = "secret", masked: Bool = false, secret: Bool = false,
                         hidden: Bool = false, locked: Bool = false, canCopy: Bool = true) -> FieldDragPayload? {
        FieldDragPolicy.payload(value: value, isMasked: masked, isSecret: secret, hiddenByPolicy: hidden,
                                repromptLocked: locked, canCopy: canCopy)
    }

    func testPlainValuesDragAsText() {
        XCTAssertEqual(payload("me@example.com"), FieldDragPayload(text: "me@example.com", concealed: false))
    }

    func testRevealablePasswordsDragConcealed() {
        XCTAssertEqual(payload(masked: true, secret: true), FieldDragPayload(text: "secret", concealed: true))
    }

    func testPasswordsHiddenByTheCollectionNeverDrag() {
        XCTAssertNil(payload(masked: true, secret: true, hidden: true))
        // The policy covers concealed values only; notes stay draggable like they stay copyable.
        XCTAssertEqual(payload("note", masked: false, secret: true, hidden: true),
                       FieldDragPayload(text: "note", concealed: false))
    }

    func testRepromptItemsDragSecretsOnlyAfterVerification() {
        XCTAssertNil(payload(masked: true, secret: true, locked: true))
        XCTAssertNil(payload("recovery codes", secret: true, locked: true), "notes of re-prompt items too")
        XCTAssertEqual(payload("me", secret: false, locked: true), FieldDragPayload(text: "me", concealed: false),
                       "a username is shown on screen anyway")
        XCTAssertEqual(payload(masked: true, secret: true, locked: false), FieldDragPayload(text: "secret", concealed: true))
    }

    func testNothingToDrag() {
        XCTAssertNil(payload(nil))
        XCTAssertNil(payload(""))
        XCTAssertNil(payload("x", canCopy: false), "a value that cannot be copied cannot be dragged")
    }

    func testItemRowsDragTheirFirstWebsite() {
        XCTAssertEqual(ItemDragPolicy.websiteURL(uris: ["androidapp://x", "https://example.com/login"]),
                       URL(string: "https://example.com/login"))
        XCTAssertEqual(ItemDragPolicy.websiteURL(uris: ["example.com"]), URL(string: "https://example.com"),
                       "a bare host is opened as HTTPS, like AutoFill matching does")
        XCTAssertNil(ItemDragPolicy.websiteURL(uris: []))
        XCTAssertNil(ItemDragPolicy.websiteURL(uris: ["not a url", "javascript:alert(1)", "file:///etc/passwd"]))
    }
}
