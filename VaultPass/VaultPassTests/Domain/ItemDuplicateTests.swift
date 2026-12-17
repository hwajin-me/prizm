import XCTest
@testable import VaultPass

final class ItemDuplicateTests: XCTestCase {
    func testEveryTypeCreatesIndependentDraft() {
        for type in ItemType.allCases {
            var original = DraftVaultItem.blank(type: type)
            original.name = "Example"
            original.metadataFields = [DraftCustomField(CustomField(name: "secret", value: "value", type: .hidden, linkedId: nil))]
            let item = VaultItem(original)
            let a = ItemDuplicate.draft(from: item)
            let b = ItemDuplicate.draft(from: item)
            XCTAssertNotEqual(a.id, item.id)
            XCTAssertNotEqual(a.id, b.id)
            XCTAssertEqual(a.name, "Example copy")
            XCTAssertNil(a.updateContext)
            XCTAssertTrue(VaultItem(a).attachments.isEmpty)
            XCTAssertEqual(a.metadataFields.first?.value, "value")
        }
    }

    func testLoginDropsPasskeysAndAttachmentIconButKeepsRelationships() {
        let fields = [
            CustomField(name: ItemMetadata.iconName, value: "attachment:icon", type: .text, linkedId: nil),
            CustomField(name: ItemMetadata.relatedName, value: "other", type: .text, linkedId: nil),
            CustomField(name: ItemMetadata.signInName, value: "item:other", type: .text, linkedId: nil)
        ]
        let item = VaultItem(id: "original", name: "Login", isFavorite: false, isDeleted: true,
            creationDate: Date(), revisionDate: Date(), content: .login(LoginContent(
                username: nil, password: nil, uris: [], totp: "seed", notes: "note", customFields: fields,
                passkeys: [PasskeySummary(rpId: "example.com", userName: "user", creationDate: nil)])))
        let draft = ItemDuplicate.draft(from: item)
        guard case .login(let login) = draft.content else { return XCTFail("Expected login") }
        XCTAssertTrue(login.passkeys.isEmpty)
        XCTAssertFalse(draft.isDeleted)
        XCTAssertNil(draft.itemMetadata.icon)
        XCTAssertEqual(draft.itemMetadata.relatedIDs, ["other"])
        XCTAssertEqual(draft.itemMetadata.signInWith, "item:other")
        XCTAssertEqual(login.totp, "seed")
    }
}
