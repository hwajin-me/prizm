import XCTest
@testable import VaultPass

/// Safari custom-field fill: which of an item's fields are released, and which boxes take them.
final class SafariCustomFieldFillTests: XCTestCase {
    private typealias F = SafariSnapshotFixture
    private let prefix = SafariPageAnalysis.customFieldKeyPrefix
    private let settings = FieldIntegrationSettings()

    private func text(_ name: String, _ value: String) -> CustomField {
        CustomField(name: name, value: value, type: .text, linkedId: nil)
    }

    private func login(_ fields: [CustomField], reprompt: Int = 0, organization: String? = nil,
                       access: ItemAccess = .unrestricted) -> VaultItem {
        VaultItem(id: "login", name: "Login", isFavorite: false, isDeleted: false, creationDate: Date(), revisionDate: Date(),
                  content: .login(LoginContent(username: "alice", password: "secret", uris: [], totp: nil, notes: nil,
                                               customFields: fields)),
                  reprompt: reprompt, organizationId: organization, access: access)
    }

    // MARK: - Released values

    func testTextHiddenAndLinkedFieldsAreReleasedForAPersonalItem() {
        let item = login([text("companyId", "ACME"),
                          CustomField(name: "pin", value: "4321", type: .hidden, linkedId: nil),
                          CustomField(name: "user", value: nil, type: .linked, linkedId: .loginUsername),
                          CustomField(name: "pass", value: nil, type: .linked, linkedId: .loginPassword)])
        XCTAssertEqual(SafariFillProjection.customFieldValues(item, configuration: settings),
                       [prefix + "companyId": "ACME", prefix + "pin": "4321", prefix + "user": "alice", prefix + "pass": "secret"])
    }

    func testHiddenValuesNeedPermissionToView() {
        let fields = [text("companyId", "ACME"), CustomField(name: "pin", value: "4321", type: .hidden, linkedId: nil),
                      CustomField(name: "pass", value: nil, type: .linked, linkedId: .loginPassword),
                      CustomField(name: "user", value: nil, type: .linked, linkedId: .loginUsername)]
        for access in [ItemAccess(viewPassword: false), ItemAccess()] {
            let values = SafariFillProjection.customFieldValues(login(fields, organization: "org", access: access), configuration: settings)
            XCTAssertEqual(values, [prefix + "companyId": "ACME", prefix + "user": "alice"],
                           "Hidden passwords, or no answer from the server, keep hidden values back")
        }
        let allowed = SafariFillProjection.customFieldValues(login(fields, organization: "org", access: ItemAccess(viewPassword: true)),
                                                             configuration: settings)
        XCTAssertEqual(allowed[prefix + "pin"], "4321")
        XCTAssertEqual(allowed[prefix + "pass"], "secret")
    }

    func testRepromptItemsReleaseNothing() {
        XCTAssertTrue(SafariFillProjection.customFieldValues(login([text("companyId", "ACME")], reprompt: 1),
                                                             configuration: settings).isEmpty)
        XCTAssertTrue(SafariFillProjection.fields(login([text("companyId", "ACME")], reprompt: 1)).isEmpty)
    }

    func testVaultPassDataDocumentsAndBooleansAreNeverReleased() throws {
        let signIn = try XCTUnwrap(settings.readNames(.signIn).first)
        let identity = IdentityContent(title: nil, firstName: "Ann", middleName: nil, lastName: "Lee", address1: nil, address2: nil,
                                       address3: nil, city: nil, state: nil, postalCode: nil, country: nil, company: nil, email: nil,
                                       phone: nil, ssn: "123-45-6789", username: nil, passportNumber: "P123", licenseNumber: "L123",
                                       notes: nil, customFields: [
                                           text(CustomFieldSections.fieldName, "[]"), text("vaultpass:person.kr-rrn", "900101-1234567"),
                                           text(signIn, "item:other"), text("tags", "work"),
                                           CustomField(name: "agree", value: "true", type: .boolean, linkedId: nil),
                                           CustomField(name: "ssn", value: nil, type: .linked, linkedId: .identitySsn),
                                           CustomField(name: "passport", value: nil, type: .linked, linkedId: .identityPassportNumber),
                                           CustomField(name: "first", value: nil, type: .linked, linkedId: .identityFirstName)])
        let item = VaultItem(id: "id", name: "Me", isFavorite: false, isDeleted: false, creationDate: Date(), revisionDate: Date(),
                             content: .identity(identity))
        XCTAssertEqual(SafariFillProjection.customFieldValues(item, configuration: settings), [prefix + "first": "Ann"])
    }

    func testValuesAreBounded() {
        var fields = (0..<30).map { text("field\($0)", "v\($0)") }
        fields.insert(text("long", String(repeating: "x", count: SafariPageAnalysis.maxCustomFieldValue + 1)), at: 0)
        fields.insert(text(String(repeating: "n", count: SafariPageAnalysis.maxCustomFieldName + 1), "v"), at: 0)
        fields.insert(text("  ", "blank name"), at: 0)
        let values = SafariFillProjection.customFieldValues(login(fields), configuration: settings)
        XCTAssertEqual(values.count, SafariPageAnalysis.maxCustomFields)
        XCTAssertNil(values[prefix + "long"])
        XCTAssertEqual(values[prefix + "field0"], "v0")
    }

    func testLoginFillCarriesCustomFieldsBesideTheStandardOnes() {
        let fields = SafariFillProjection.fields(login([text("companyId", "ACME")]))
        XCTAssertEqual(fields["username"], "alice")
        XCTAssertEqual(fields["current-password"], "secret")
        XCTAssertEqual(fields[prefix + "companyId"], "ACME")
    }

    // MARK: - Boxes

    private func page(_ extra: [SafariFieldSnapshot]) -> SafariPageSnapshot {
        F.page([F.field(0, autocomplete: "username"), F.field(1, type: "password", autocomplete: "current-password")] + extra)
    }
    private let standard = ["username": "alice", "current-password": "secret"]

    func testExactNameOrIdFillsBesideTheLogin() {
        var byID = F.field(3, label: "Branch")
        byID.idAttribute = "branch"
        let values = standard.merging([prefix + "favoriteColor": "ACME", prefix + "branch": "Seoul"]) { $1 }
        XCTAssertEqual(F.assignments(SafariPageAnalysis.plan(values: values, snapshot: page([F.field(2, name: "favoriteColor"), byID]))),
                       [0: "alice", 1: "secret", 2: "ACME", 3: "Seoul"])
    }

    func testLabelMatchIgnoresCaseSpacingAndMarks() {
        let values = standard.merging([prefix + "Favorite Color": "blue"]) { $1 }
        XCTAssertEqual(F.assignments(SafariPageAnalysis.plan(values: values, snapshot: page([F.field(2, label: "  favorite   COLOR: *")])))[2],
                       "blue")
        XCTAssertEqual(SafariPageAnalysis.labelKey(" Favorite  Color *: "), "favorite color")
    }

    func testExactNameWinsOverALabel() {
        let values = standard.merging([prefix + "code": "X1"]) { $1 }
        let snapshot = page([F.field(2, label: "code"), F.field(3, name: "code")])
        XCTAssertEqual(F.assignments(SafariPageAnalysis.plan(values: values, snapshot: snapshot)), [0: "alice", 1: "secret", 3: "X1"])
    }

    func testNameMatchIsCaseSensitiveLikeHTML() {
        let values = standard.merging([prefix + "favoriteColor": "ACME"]) { $1 }
        XCTAssertNil(F.assignments(SafariPageAnalysis.plan(values: values, snapshot: page([F.field(2, name: "FAVORITECOLOR")])))[2])
    }

    func testHiddenAndHoneypotBoxesAreNeverFilled() {
        let values = standard.merging([prefix + "favoriteColor": "ACME"]) { $1 }
        let hiddenType = F.field(2, type: "hidden", name: "favoriteColor")
        var transparent = F.field(3, name: "favoriteColor")
        transparent.visibility.opacity = 0
        var offCanvas = F.field(4, name: "favoriteColor")
        offCanvas.rect = SafariRect(x: -5000, y: 100, width: 200, height: 24)
        offCanvas.visibility = F.visible(offCanvas.rect)
        var tiny = F.field(5, name: "favoriteColor")
        tiny.rect = SafariRect(x: 20, y: 300, width: 1, height: 1)
        tiny.visibility = F.visible(tiny.rect)
        var readOnly = F.field(6, name: "favoriteColor")
        readOnly.readOnly = true
        let filled = F.assignments(SafariPageAnalysis.plan(values: values, snapshot: page([hiddenType, transparent, offCanvas, tiny, readOnly])))
        XCTAssertEqual(filled, [0: "alice", 1: "secret"])
    }

    func testSelectsAndCheckboxesAreNeverFilled() {
        let values = standard.merging([prefix + "plan": "pro"]) { $1 }
        var select = F.field(2, name: "plan")
        select.tag = "select"
        let checkbox = F.field(3, type: "checkbox", name: "plan")
        XCTAssertEqual(F.assignments(SafariPageAnalysis.plan(values: values, snapshot: page([select, checkbox]))), [0: "alice", 1: "secret"])
    }

    func testOnlyTheFilledFormTakesCustomFields() {
        let values = standard.merging([prefix + "favoriteColor": "ACME"]) { $1 }
        let elsewhere = F.field(2, name: "favoriteColor", form: 1)
        let snapshot = F.page([F.field(0, autocomplete: "username"), F.field(1, type: "password", autocomplete: "current-password"), elsewhere],
                              formCount: 2)
        XCTAssertEqual(F.assignments(SafariPageAnalysis.plan(values: values, snapshot: snapshot)), [0: "alice", 1: "secret"])
    }

    func testCustomFieldsAloneFillTheirBestForm() {
        let snapshot = F.page([F.field(0, name: "a", form: 0), F.field(1, name: "b", form: 1), F.field(2, name: "c", form: 1)], formCount: 2)
        let values = [prefix + "a": "1", prefix + "b": "2", prefix + "c": "3"]
        XCTAssertEqual(F.assignments(SafariPageAnalysis.plan(values: values, snapshot: snapshot)), [1: "2", 2: "3"])
    }

    func testABoxTakesOneValueAndLengthsAreRespected() {
        let values = standard.merging([prefix + "code": "123456", prefix + "otp": "12"]) { $1 }
        var short = F.field(2, name: "code", maxLength: 4)
        short.idAttribute = "otp"
        XCTAssertEqual(F.assignments(SafariPageAnalysis.plan(values: values, snapshot: page([short])))[2], "12",
                       "Too long for the box by name; the id match fills it")
        let none = F.assignments(SafariPageAnalysis.plan(values: [prefix + "nothing": "x"], snapshot: page([])))
        XCTAssertTrue(none.isEmpty)
    }
}
