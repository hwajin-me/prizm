import XCTest
@testable import VaultPass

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

    func testSearchListComparisonUsesRevisionsNotWholeItems() async {
        func note(_ id: String, notes: String?, revision: Double = 0, favorite: Bool = false) -> VaultItem {
            VaultItem(id: id, name: id, isFavorite: favorite, isDeleted: false,
                      creationDate: Date(timeIntervalSince1970: 0), revisionDate: Date(timeIntervalSince1970: revision),
                      content: .secureNote(SecureNoteContent(notes: notes, customFields: [])))
        }
        let original = note("a", notes: "one")
        let samePreview = await VaultBrowserViewModel.itemsDiffer([original], [note("a", notes: "two")])
        XCTAssertTrue(samePreview, "a note's text is its row subtitle")
        let unchanged = await VaultBrowserViewModel.itemsDiffer([original], [note("a", notes: "one")])
        XCTAssertFalse(unchanged)
        let newRevision = await VaultBrowserViewModel.itemsDiffer([original], [note("a", notes: "two", revision: 60)])
        XCTAssertTrue(newRevision)
        let favorited = await VaultBrowserViewModel.itemsDiffer([original], [note("a", notes: "one", favorite: true)])
        XCTAssertTrue(favorited, "favorite is per user and can change without a new revision")
    }

    /// Attachments are patched locally without a new revision; the row's badge must follow.
    func testSearchListComparisonSeesAttachmentAndRowChangesWithoutANewRevision() async {
        func login(attachments: [Attachment] = [], username: String? = "alex", totp: String? = nil,
                   uri: String = "https://example.com", fields: [CustomField] = []) -> VaultItem {
            VaultItem(id: "a", name: "A", isFavorite: false, isDeleted: false,
                      creationDate: Date(timeIntervalSince1970: 0), revisionDate: Date(timeIntervalSince1970: 0),
                      content: .login(LoginContent(username: username, password: "secret",
                                                   uris: [LoginURI(uri: uri, matchType: nil)], totp: totp,
                                                   notes: nil, customFields: fields)),
                      attachments: attachments)
        }
        let base = login()
        let file = Attachment(id: "file-1", fileName: "scan.pdf", encryptedKey: "k", size: 1_024, sizeName: "1 KB",
                              url: nil, isUploadIncomplete: false)
        let cases: [(String, VaultItem)] = [
            ("first attachment added", login(attachments: [file])),
            ("username shown as subtitle", login(username: "sam")),
            ("one-time code badge", login(totp: "JBSWY3DPEHPK3PXP")),
            ("favicon host", login(uri: "https://other.example")),
            ("tags", login(fields: [CustomField(name: "Tags", value: "Work", type: .text, linkedId: nil)])),
        ]
        for (change, item) in cases {
            let differs = await VaultBrowserViewModel.itemsDiffer([base], [item])
            XCTAssertTrue(differs, change)
            let back = await VaultBrowserViewModel.itemsDiffer([item], [base])
            XCTAssertTrue(back, "\(change) removed")
        }
        let passwordOnly = VaultItem(id: "a", name: "A", isFavorite: false, isDeleted: false,
                                     creationDate: base.creationDate, revisionDate: base.revisionDate,
                                     content: .login(LoginContent(username: "alex", password: "other",
                                                                  uris: [LoginURI(uri: "https://example.com", matchType: nil)],
                                                                  totp: nil, notes: nil, customFields: [])))
        let unchanged = await VaultBrowserViewModel.itemsDiffer([base], [passwordOnly])
        XCTAssertFalse(unchanged, "a row never shows the password")
    }

    func testEmptyStateNamesWhatLimitsASearch() {
        XCTAssertEqual(ItemListEmptyState(searchQuery: "bank", scopeTitle: "Work", filter: .passkey, canCreate: true),
                       .noResults(query: "bank", scope: "Work", filter: .passkey))
        XCTAssertEqual(ItemListEmptyState.noResultsMessage(query: "bank", scope: "Work", filter: .passkey),
                       "No items in “Work” with the filter “With Passkey” match “bank”.")
        XCTAssertEqual(ItemListEmptyState(searchQuery: "bank", scopeTitle: nil, filter: .all, canCreate: true),
                       .noResults(query: "bank", scope: nil, filter: nil))
        XCTAssertTrue(ItemListEmptyState.noResultsMessage(query: "bank", scope: nil, filter: nil).contains("operators"))
    }

    func testEmptyStateWithoutSearch() {
        XCTAssertEqual(ItemListEmptyState(searchQuery: nil, scopeTitle: "Work", filter: .shared, canCreate: true),
                       .filtered(.shared))
        XCTAssertEqual(ItemListEmptyState(searchQuery: nil, scopeTitle: nil, filter: .all, canCreate: true),
                       .empty(canCreate: true))
        XCTAssertEqual(ItemListEmptyState(searchQuery: nil, scopeTitle: nil, filter: .all, canCreate: false),
                       .empty(canCreate: false), "read-only vaults offer no New Item")
    }

    func testFieldLinkKinds() {
        XCTAssertEqual(FieldLinkKind(URL(string: "tel:+15555550100")!), .phone)
        XCTAssertEqual(FieldLinkKind(URL(string: "https://maps.apple.com/?address=1%20Main%20St")!), .maps)
        XCTAssertEqual(FieldLinkKind(URL(string: "https://example.com")!), .web)
        XCTAssertEqual(FieldLinkKind.maps.menuTitle, "Open in Maps")
    }
}
