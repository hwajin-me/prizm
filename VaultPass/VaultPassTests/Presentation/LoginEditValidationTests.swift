import XCTest
@testable import VaultPass

@MainActor
final class LoginEditValidationTests: XCTestCase {
    func testNameValidationWaitsForInteraction() {
        let item = VaultItem(id: "new", name: "", isFavorite: false, isDeleted: false,
            creationDate: .now, revisionDate: .now,
            content: .secureNote(SecureNoteContent(notes: "", customFields: [])))
        let model = ItemEditViewModel(item: item, useCase: EditVaultItemUseCaseImpl(repository: MockVaultRepository()))
        XCTAssertNil(model.nameValidationError)
        XCTAssertFalse(model.canSave)
        model.save()
        XCTAssertEqual(model.nameValidationError, "Name is required")
        model.draft.name = "Name"
        XCTAssertNil(model.nameValidationError)
        model.draft.name = " "
        XCTAssertEqual(model.nameValidationError, "Name is required")
    }

    func testEmptyLoginCanBeSavedAndUnsafeURICannot() {
        let item = VaultItem(id: "login", name: "Name only", isFavorite: false, isDeleted: false,
                             creationDate: Date(), revisionDate: Date(), content: .login(LoginContent(
                                username: nil, password: nil, uris: [], totp: nil, notes: nil, customFields: [])))
        let model = ItemEditViewModel(item: item, useCase: EditVaultItemUseCaseImpl(repository: MockVaultRepository()))
        XCTAssertTrue(model.canSave)
        guard case .login(var login) = model.draft.content else { return XCTFail("Expected login") }
        login.uris = [DraftLoginURI()]
        login.uris[0].uri = "javascript:alert(1)"
        model.draft.content = .login(login)
        XCTAssertFalse(model.canSave)
        XCTAssertNotNil(model.uriValidationError)
        login.uris[0].uri = "myapp://path"
        model.draft.content = .login(login)
        XCTAssertTrue(model.canSave)
    }
    func testUnchangedLegacyURIIsPreservedButChangedUnsafeURIIsRejected() {
        let item = VaultItem(id: "legacy", name: "Legacy", isFavorite: false, isDeleted: false,
            creationDate: .now, revisionDate: .now, content: .login(LoginContent(
                username: nil, password: nil,
                uris: [LoginURI(uri: "ssh:legacy", matchType: .regularExpression)],
                totp: nil, notes: nil, customFields: [])))
        let model = ItemEditViewModel(item: item, useCase: EditVaultItemUseCaseImpl(repository: MockVaultRepository()))
        XCTAssertNil(model.uriValidationError)
        guard case .login(var login) = model.draft.content else { return XCTFail("Expected login") }
        login.uris[0].uri = "javascript:alert(1)"
        model.draft.content = .login(login)
        XCTAssertNotNil(model.uriValidationError)
    }

    func testTOTPSecretValidationAndRemoval() {
        let item = VaultItem(id: "totp", name: "TOTP", isFavorite: false, isDeleted: false,
            creationDate: .now, revisionDate: .now, content: .login(LoginContent(
                username: nil, password: nil, uris: [], totp: nil, notes: nil, customFields: [])))
        let model = ItemEditViewModel(item: item, useCase: EditVaultItemUseCaseImpl(repository: MockVaultRepository()))
        guard case .login(var login) = model.draft.content else { return XCTFail("Expected login") }
        for seed in ["JBSWY3DPEHPK3PXP", "otpauth://totp/VaultPass?secret=JBSWY3DPEHPK3PXP"] {
            login.totp = seed
            model.draft.content = .login(login)
            XCTAssertNil(model.totpValidationError)
            guard case .login(let saved) = VaultItem(model.draft).content else { return XCTFail("Expected login") }
            XCTAssertEqual(saved.totp, seed)
        }
        login.totp = "not!base32"
        model.draft.content = .login(login)
        XCTAssertFalse(model.canSave)
        login.totp = nil
        model.draft.content = .login(login)
        XCTAssertNil(model.totpValidationError)
        XCTAssertTrue(model.canSave)
    }

    func testCustomFieldsCanBeAddedRenamedAndRemoved() {
        var draft = DraftVaultItem.blank(type: .login)
        guard case .login(var login) = draft.content else { return XCTFail("Expected login") }
        login.customFields = [DraftCustomField(name: "Text", type: .text),
                              DraftCustomField(name: "Hidden", type: .hidden),
                              DraftCustomField(name: "Flag", type: .boolean)]
        login.customFields[0].name = "Renamed"
        login.customFields[1].value = "secret"
        login.customFields.removeLast()
        draft.content = .login(login)
        guard case .login(let saved) = VaultItem(draft).content else { return XCTFail("Expected login") }
        XCTAssertEqual(saved.customFields.map(\.name), ["Renamed", "Hidden"])
        XCTAssertEqual(saved.customFields.last?.value, "secret")
        XCTAssertEqual(saved.customFields.last?.type, .hidden)
    }
}
