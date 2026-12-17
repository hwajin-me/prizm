import XCTest
@testable import VaultPass

/// Identity document presentation rules: menu order, expiry state and normalisation on save.
final class DocumentTemplateUITests: XCTestCase {

    func testRegionDocumentsComeFirst() {
        let japan = DocumentMenu.ordered(region: "JP")
        XCTAssertEqual(Array(japan.prefix(3)), [.jpMyNumberCard, .jpResidenceCard, .jpDriversLicense])
        XCTAssertEqual(Set(japan), Set(ItemTemplate.documents), "nothing is lost or duplicated")
        let korea = DocumentMenu.ordered(region: "KR")
        XCTAssertEqual(Array(korea.prefix(2)), [.krDriversLicense, .krResidentRegistrationCard])
        let elsewhere = DocumentMenu.ordered(region: "FR")
        XCTAssertEqual(elsewhere.first, .passport, "international documents lead outside JP and KR")
        XCTAssertFalse(DocumentMenu.otherTemplates.contains(where: ItemTemplate.documents.contains))
    }

    private func passportFields(expiry: String) throws -> [CustomField] {
        let template = ItemTemplate.passport
        let field = try XCTUnwrap(template.fields.first(where: \.expiry), "passports have an expiry date")
        return template.serialize([field.key: expiry])
    }

    func testExpiryStates() throws {
        let now = ItemTemplate.date("2026-12-16")!
        let expired = try XCTUnwrap(DocumentExpiry.status(template: .passport, fields: passportFields(expiry: "2026-01-01"), now: now))
        XCTAssertEqual(expired.state, .expired)
        XCTAssertTrue(expired.text().hasPrefix("Expired on"))
        let soon = try XCTUnwrap(DocumentExpiry.status(template: .passport, fields: passportFields(expiry: "2027-03-01"), now: now))
        XCTAssertEqual(soon.state, .expiresSoon, "passports warn six months ahead")
        let valid = try XCTUnwrap(DocumentExpiry.status(template: .passport, fields: passportFields(expiry: "2030-01-01"), now: now))
        XCTAssertEqual(valid.state, .valid)
        XCTAssertNotEqual(expired.symbol, valid.symbol, "state is carried by the symbol and text, not colour")
        XCTAssertNil(DocumentExpiry.status(template: .passport, fields: [], now: now))
    }

    func testNormalizerLeavesItemsWithoutTemplatesAlone() {
        let item = VaultItem(id: "n", name: "Note", isFavorite: false, isDeleted: false, creationDate: .now, revisionDate: .now,
                             content: .secureNote(SecureNoteContent(notes: "x", customFields: [
                                CustomField(name: "Plain", value: " a b ", type: .text, linkedId: nil)])))
        let draft = DraftVaultItem(item)
        XCTAssertEqual(DraftTemplateNormalizer.normalized(draft), draft)
    }

    func testHintsJoinTheLabel() {
        XCTAssertEqual(DocumentLabels.label(for: ItemTemplate.Field(key: "k", label: "Number", hint: "番号")), "Number (番号)")
        XCTAssertEqual(DocumentLabels.label(for: ItemTemplate.Field(key: "k", label: "Number")), "Number")
    }
}

extension DocumentTemplateUITests {
    /// Saving rewrites only the template values changed in this edit.
    func testNormalizerTouchesOnlyChangedFields() throws {
        let template = ItemTemplate.passport
        // The two machine-readable zone lines: both formatted, same format, so one raw value fits both.
        let formatted = ["mrz1", "mrz2"]
        guard formatted.allSatisfy({ key in template.fields.contains { $0.key == key && $0.format != nil } }) else {
            return XCTFail("passport keeps its formatted MRZ lines")
        }
        let raw = "p<kor  abc"
        let fields = template.serialize([formatted[0]: raw, formatted[1]: raw])
        let item = VaultItem(id: "p", name: "Passport", isFavorite: false, isDeleted: false, creationDate: .now, revisionDate: .now,
                             content: .identity(IdentityContent(title: nil, firstName: nil, middleName: nil, lastName: nil,
                                                                address1: nil, address2: nil, address3: nil, city: nil, state: nil,
                                                                postalCode: nil, country: nil, company: nil, email: nil, phone: nil,
                                                                ssn: nil, username: nil, passportNumber: nil, licenseNumber: nil,
                                                                notes: nil, customFields: fields)))
        let original = DraftVaultItem(item)
        var edited = original
        guard case .identity(var identity) = edited.content else { return XCTFail("identity expected") }
        let changedName = template.prefix + formatted[1]
        let index = try XCTUnwrap(identity.customFields.firstIndex { $0.name == changedName })
        identity.customFields[index].value = raw + "x"
        edited.content = .identity(identity)

        let saved = DraftTemplateNormalizer.normalized(edited, original: original)
        guard case .identity(let result) = saved.content else { return XCTFail("identity expected") }
        let untouched = result.customFields.first { $0.name == template.prefix + formatted[0] }
        XCTAssertEqual(untouched?.value, raw, "an untouched value is saved exactly as it was")
        let expected = template.normalizing(identity.customFields)[index].value
        XCTAssertEqual(result.customFields[index].value, expected, "the edited value is normalised")
    }
}
