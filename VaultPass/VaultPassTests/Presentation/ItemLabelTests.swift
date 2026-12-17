import XCTest
@testable import VaultPass

/// The shared label vocabulary of the detail header and list rows.
final class ItemLabelTests: XCTestCase {

    private func item(favorite: Bool = false, reprompt: Int = 0, totp: String? = nil) -> VaultItem {
        VaultItem(id: "1", name: "Bank", isFavorite: favorite, isDeleted: false, creationDate: .now, revisionDate: .now,
                  content: .login(LoginContent(username: "u", password: "p", uris: [], totp: totp, notes: nil, customFields: [])),
                  reprompt: reprompt)
    }

    func testLabelsAreOrderedTypeLocationTraits() {
        let labels = ItemLabelKind.labels(for: item(favorite: true, reprompt: 1, totp: "JBSWY3DPEHPK3PXP"),
                                          typeName: "Login", typeSymbol: "key", folderName: "Finance",
                                          organizationName: "Team", collectionNames: ["Shared"],
                                          permissions: ItemPermissions(edit: false))
        XCTAssertEqual(labels, [.type("Login", symbol: "key"), .favorite, .organization("Team"), .collection("Shared"),
                                .folder("Finance"), .reprompt, .oneTimeCode, .readOnly])
    }

    func testPlainItemHasOnlyItsType() {
        let labels = ItemLabelKind.labels(for: item(), typeName: "Login", typeSymbol: "key", folderName: nil,
                                          organizationName: nil, collectionNames: [], permissions: .full)
        XCTAssertEqual(labels, [.type("Login", symbol: "key")])
    }

    func testEveryLabelHasTextAndSymbol() {
        let all: [ItemLabelKind] = [.type("Card", symbol: "creditcard"), .folder("F"), .collection("C"), .organization("O"),
                                    .favorite, .reprompt, .passkey, .oneTimeCode, .attachments, .readOnly, .hiddenSecrets]
        for kind in all {
            XCTAssertFalse(kind.title.isEmpty)
            XCTAssertFalse(kind.symbol.isEmpty)
            XCTAssertFalse(kind.explanation.isEmpty, "VoiceOver and tooltips need words, not colour")
        }
    }
}
