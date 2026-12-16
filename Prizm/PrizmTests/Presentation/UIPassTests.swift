import XCTest
@testable import Prizm

/// UI pass: linked custom fields, field links (Maps, phone, web).
final class UIPassTests: XCTestCase {

    func testLinkedFieldsResolveTheItemsOwnValues() {
        let login = ItemContent.login(LoginContent(username: "octocat", password: "s3cret", uris: [], totp: nil,
                                                   notes: nil, customFields: []))
        XCTAssertEqual(LinkedFieldValue.value(.loginUsername, in: login), "octocat")
        XCTAssertEqual(LinkedFieldValue.value(.loginPassword, in: login), "s3cret")
        XCTAssertNil(LinkedFieldValue.value(.cardNumber, in: login), "a link to another type's field has no value")

        let card = ItemContent.card(CardContent(cardholderName: "A. Person", brand: "Visa", number: "4111111111111111",
                                                expMonth: "04", expYear: "2030", code: "123", notes: nil, customFields: []))
        XCTAssertEqual(LinkedFieldValue.value(.cardCode, in: card), "123")
        XCTAssertEqual(LinkedFieldValue.value(.cardExpYear, in: card), "2030")
    }

    func testLinkedSecretsAreMaskedAndGated() {
        // Masked rows are what FieldRowView hides behind re-prompt and "hide passwords".
        for secret: LinkedFieldId in [.loginPassword, .cardCode, .cardNumber, .identitySsn,
                                      .identityPassportNumber, .identityLicenseNumber] {
            XCTAssertTrue(LinkedFieldValue.isConcealed(secret), "\(secret)")
        }
        for plain: LinkedFieldId in [.loginUsername, .cardBrand, .identityEmail] {
            XCTAssertFalse(LinkedFieldValue.isConcealed(plain), "\(plain)")
        }
    }

    func testSearchListComparisonDetectsOrderAndContentChanges() async {
        func note(_ id: String, _ name: String) -> VaultItem {
            VaultItem(id: id, name: name, isFavorite: false, isDeleted: false,
                      creationDate: Date(timeIntervalSince1970: 0), revisionDate: Date(timeIntervalSince1970: 0),
                      content: .secureNote(SecureNoteContent(notes: nil, customFields: [])))
        }
        let a = note("a", "A"), b = note("b", "B")
        let unchanged = await VaultBrowserViewModel.itemsDiffer([a, b], [a, b])
        XCTAssertFalse(unchanged)
        let reordered = await VaultBrowserViewModel.itemsDiffer([a, b], [b, a])
        XCTAssertTrue(reordered)
        let edited = await VaultBrowserViewModel.itemsDiffer([a, b], [a, note("b", "B2")])
        XCTAssertTrue(edited, "an edit that keeps IDs and order still rebuilds the rows")
        let shorter = await VaultBrowserViewModel.itemsDiffer([a, b], [a])
        XCTAssertTrue(shorter)
    }

    func testFieldLinkKinds() {
        XCTAssertEqual(FieldLinkKind(URL(string: "tel:+15555550100")!), .phone)
        XCTAssertEqual(FieldLinkKind(URL(string: "https://maps.apple.com/?address=1%20Main%20St")!), .maps)
        XCTAssertEqual(FieldLinkKind(URL(string: "https://example.com")!), .web)
        XCTAssertEqual(FieldLinkKind.maps.menuTitle, "Open in Maps")
    }
}
