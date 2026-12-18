import XCTest
@testable import VaultPass

final class ItemMergeTests: XCTestCase {
    private func item(_ id: String, username: String? = nil, notes: String? = nil) -> VaultItem {
        VaultItem(id: id, name: id, isFavorite: false, isDeleted: false,
                  creationDate: .distantPast, revisionDate: .distantPast,
                  content: .login(LoginContent(username: username, password: nil, uris: [], totp: nil,
                                               notes: notes, customFields: [])))
    }

    func testKeepsIdentityAndPreservesConflictingUsernameAndNotes() throws {
        let a = item("a", username: "first", notes: "original")
        let b = item("b", username: "second", notes: "extra")
        let draft = try ItemMerge.merge([a, b], keeping: "a")
        XCTAssertEqual(draft.id, "a")
        guard case .login(let login) = draft.content else { return XCTFail() }
        XCTAssertEqual(login.username, "first")
        XCTAssertEqual(login.customFields.first?.name, "Username (b)")
        XCTAssertEqual(login.customFields.first?.value, "second")
        XCTAssertTrue(login.notes?.contains("extra") == true)
        XCTAssertTrue(login.notes?.contains("b") == true)
    }

    func testRefusesTrashDifferentOrganizationsAndMissingKeeper() {
        let a = item("a"), b = item("b")
        XCTAssertThrowsError(try ItemMerge.merge([a, b.with(isDeleted: true)], keeping: "a"))
        XCTAssertThrowsError(try ItemMerge.merge([a, b], keeping: "missing"))
        XCTAssertThrowsError(try ItemMerge.merge([a], keeping: "a"))
    }

    func testIdenticalNotesAreNotAppended() throws {
        let result = try ItemMerge.merge([item("a", notes: "same"), item("b", notes: "same")], keeping: "a")
        guard case .login(let login) = result.content else { return XCTFail() }
        XCTAssertEqual(login.notes, "same")
    }

    private func withContent(_ id: String, _ content: ItemContent, organization: String? = nil) -> VaultItem {
        VaultItem(id: id, name: id, isFavorite: false, isDeleted: false,
                  creationDate: .distantPast, revisionDate: .distantPast,
                  content: content, organizationId: organization)
    }

    func testURINormalizationFieldsAndTags() throws {
        func login(_ uri: String, fields: [CustomField]) -> ItemContent {
            .login(LoginContent(username: nil, password: nil,
                                uris: [LoginURI(uri: uri, matchType: .exact)], totp: nil,
                                notes: nil, customFields: fields))
        }
        let duplicate = CustomField(name: "Shared", value: "same", type: .text, linkedId: nil)
        let a = withContent("a", login("https://EXAMPLE.com/", fields: [duplicate,
            CustomField(name: "Clash", value: "one", type: .text, linkedId: nil),
            CustomField(name: "Tags", value: "Work", type: .text, linkedId: nil)]))
        let b = withContent("b", login("https://example.com:443", fields: [duplicate,
            CustomField(name: "Clash", value: "two", type: .text, linkedId: nil),
            CustomField(name: "Tags", value: "work, Personal", type: .text, linkedId: nil)]))
        let draft = try ItemMerge.merge([a, b], keeping: "a")
        guard case .login(let login) = draft.content else { return XCTFail() }
        XCTAssertEqual(login.uris.count, 1)
        XCTAssertEqual(login.uris.first?.matchType, .exact)
        XCTAssertEqual(login.customFields.filter { $0.name == "Shared" }.count, 1)
        XCTAssertEqual(login.customFields.first { $0.name == "Clash (b)" }?.value, "two")
        XCTAssertEqual(ItemTags.tags(in: draft.metadataFields.map(\.customField)), ["Work", "Personal"])
    }

    func testSourcePasswordHistoryIsKeptAsHiddenFields() throws {
        var old = LoginContent(username: nil, password: "current", uris: [], totp: nil, notes: nil, customFields: [])
        old.passwordHistory = [PasswordHistoryEntry(password: "retired", lastUsedDate: .distantPast),
                               PasswordHistoryEntry(password: "current", lastUsedDate: .distantPast)]
        let draft = try ItemMerge.merge([item("a"), withContent("b", .login(old))], keeping: "a")
        guard case .login(let login) = draft.content else { return XCTFail() }
        let previous = login.customFields.filter { $0.name.hasPrefix("Previous Password") }
        XCTAssertEqual(previous.map(\.value), ["retired"])
        XCTAssertEqual(previous.first?.type, .hidden)
    }

    func testSameAddressWithAnotherMatchRuleIsKept() throws {
        func login(_ match: URIMatchType) -> ItemContent {
            .login(LoginContent(username: nil, password: nil, uris: [LoginURI(uri: "https://example.com", matchType: match)],
                                totp: nil, notes: nil, customFields: []))
        }
        let draft = try ItemMerge.merge([withContent("a", login(.exact)), withContent("b", login(.host))], keeping: "a")
        guard case .login(let result) = draft.content else { return XCTFail() }
        XCTAssertEqual(result.uris.map(\.matchType), [.exact, .host])
    }

    func testRefusesOrganizationItemsInDifferentCollections() {
        func org(_ id: String, _ collections: [String]) -> VaultItem {
            VaultItem(id: id, name: id, isFavorite: false, isDeleted: false, creationDate: .distantPast,
                      revisionDate: .distantPast, content: item(id).content, organizationId: "o", collectionIds: collections)
        }
        XCTAssertThrowsError(try ItemMerge.merge([org("a", ["c1"]), org("b", ["c2"])], keeping: "a", canModify: { _ in true }))
        XCTAssertNoThrow(try ItemMerge.merge([org("a", ["c1", "c2"]), org("b", ["c2", "c1"])], keeping: "a", canModify: { _ in true }))
    }

    func testRefusesSourcesWhoseAttachmentsOrPasskeysWouldBeLost() {
        let file = Attachment(id: "f", fileName: "f.txt", encryptedKey: "k", size: 1, sizeName: "1 B", url: nil, isUploadIncomplete: false)
        let withFile = VaultItem(id: "b", name: "b", isFavorite: false, isDeleted: false, creationDate: .distantPast,
                                 revisionDate: .distantPast, content: item("b").content, attachments: [file])
        XCTAssertThrowsError(try ItemMerge.merge([item("a"), withFile], keeping: "a", canModify: { _ in true }))
        XCTAssertEqual(ItemMerge.defaultKeeper([item("a"), withFile]), "b")
        XCTAssertEqual(ItemMerge.defaultKeeper([item("b"), item("a")]), "a")
        // The kept item may carry them: nothing is moved.
        XCTAssertNoThrow(try ItemMerge.merge([withFile, item("a")], keeping: "b", canModify: { _ in true }))

        let passkey = PasskeySummary(rpId: "example.com", userName: "me", creationDate: nil)
        let withPasskey = withContent("b", .login(LoginContent(username: nil, password: nil, uris: [], totp: nil,
                                                               notes: nil, customFields: [], passkeys: [passkey])))
        XCTAssertEqual(ItemMerge.defaultKeeper([item("a"), withPasskey]), "b")
        XCTAssertThrowsError(try ItemMerge.merge([item("a"), withPasskey], keeping: "a", canModify: { _ in true }))
    }

    func testProtectedSourceKeepsTheMergedItemProtected() throws {
        let protected = VaultItem(id: "b", name: "b", isFavorite: false, isDeleted: false, creationDate: .distantPast,
                                  revisionDate: .distantPast, content: item("b").content, reprompt: 1)
        XCTAssertEqual(try ItemMerge.merge([item("a"), protected], keeping: "a", canModify: { _ in true }).reprompt, 1)
    }

    func testRefusesMixedTypesReadOnlyAndOrganizations() {
        let a = item("a")
        let note = withContent("b", .secureNote(SecureNoteContent(notes: nil, customFields: [])))
        XCTAssertThrowsError(try ItemMerge.merge([a, note], keeping: "a"))
        XCTAssertThrowsError(try ItemMerge.merge([a, item("b")], keeping: "a", canModify: { _ in false }))
        let org = withContent("b", a.content, organization: "org")
        XCTAssertThrowsError(try ItemMerge.merge([a, org], keeping: "a"))
    }

    func testCardsFillEmptyFieldsAndPreserveConflicts() throws {
        func card(_ holder: String?, _ number: String?) -> ItemContent {
            .card(CardContent(cardholderName: holder, brand: nil, number: number,
                              expMonth: nil, expYear: nil, code: nil, notes: nil, customFields: []))
        }
        let draft = try ItemMerge.merge([withContent("a", card(nil, "1111")),
                                         withContent("b", card("Holder", "2222"))], keeping: "a")
        guard case .card(let card) = draft.content else { return XCTFail() }
        XCTAssertEqual(card.cardholderName, "Holder")
        XCTAssertEqual(card.number, "1111")
        XCTAssertEqual(card.customFields.first?.value, "2222")
        XCTAssertEqual(card.customFields.first?.type, .hidden)
    }

    func testSecureNotesMerge() throws {
        let a = withContent("a", .secureNote(SecureNoteContent(notes: "one", customFields: [])))
        let b = withContent("b", .secureNote(SecureNoteContent(notes: "two", customFields: [])))
        let draft = try ItemMerge.merge([a, b], keeping: "a")
        guard case .secureNote(let note) = draft.content else { return XCTFail() }
        XCTAssertEqual(note.notes, "one\n\n--- b ---\ntwo")
    }

    func testIdentityFillsEmptyValuesAndKeepsConflicts() throws {
        var a = DraftVaultItem.blank(type: .identity)
        var b = DraftVaultItem.blank(type: .identity)
        guard case .identity(var first) = a.content, case .identity(var second) = b.content else { return XCTFail() }
        first.email = "first@example.test"
        second.email = "second@example.test"
        second.city = "City"
        a.content = .identity(first)
        b.content = .identity(second)
        let keeper = VaultItem(a), source = VaultItem(b)
        let draft = try ItemMerge.merge([keeper, source], keeping: keeper.id)
        guard case .identity(let result) = draft.content else { return XCTFail() }
        XCTAssertEqual(result.email, first.email)
        XCTAssertEqual(result.city, "City")
        XCTAssertTrue(result.customFields.contains { $0.value == second.email })
    }

    func testSSHKeysPreserveConflictingPrivateKeyAsHiddenField() throws {
        let a = withContent("a", .sshKey(SSHKeyContent(privateKey: "first", publicKey: nil,
            keyFingerprint: nil, notes: nil, customFields: [])))
        let b = withContent("b", .sshKey(SSHKeyContent(privateKey: "second", publicKey: nil,
            keyFingerprint: nil, notes: nil, customFields: [])))
        let draft = try ItemMerge.merge([a, b], keeping: "a")
        guard case .sshKey(let result) = draft.content else { return XCTFail() }
        XCTAssertEqual(result.privateKey, "first")
        XCTAssertEqual(result.customFields.first?.type, .hidden)
        XCTAssertEqual(result.customFields.first?.value, "second")
    }
}
