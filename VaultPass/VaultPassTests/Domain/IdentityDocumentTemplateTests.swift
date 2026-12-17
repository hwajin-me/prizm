import XCTest
@testable import VaultPass

/// Identity-document templates: number formats (warn only), national-number privacy and
/// expiry discovery. Uses made-up numbers only.
final class IdentityDocumentTemplateTests: XCTestCase {

    private func item(_ template: ItemTemplate, values: [String: String],
                      license: String? = nil, passport: String? = nil) -> VaultItem {
        var draft = DraftVaultItem.blank(template: template)
        guard case .identity(var identity) = draft.content else {
            XCTFail("Document templates are identities")
            return VaultItem(draft)
        }
        identity.customFields = template.serialize(values).map(DraftCustomField.init)
        identity.licenseNumber = license
        identity.passportNumber = passport
        draft.content = .identity(identity)
        return VaultItem(draft)
    }

    func testEveryDocumentIsAnIdentityAndRoundTrips() {
        for template in ItemTemplate.documents {
            XCTAssertTrue(template.isIdentity)
            XCTAssertEqual(VaultItem(DraftVaultItem.blank(template: template)).template, template)
        }
        XCTAssertFalse(ItemTemplate.bankAccount.isIdentity)
    }

    func testNationalNumbersNeverUseSSNAndAreConcealed() {
        for template in ItemTemplate.allCases where template != .person {
            XCTAssertNotEqual(template.documentNumberStorage, .ssn)
            XCTAssertFalse(template.nativeIdentityFields.contains(.ssn), "\(template)")
            for field in template.fields where field.nationalNumber {
                XCTAssertTrue(field.hidden)
                XCTAssertEqual(field.kind, .masked)
                XCTAssertTrue(ItemTemplate.isNationalNumberField(template.prefix + field.key))
            }
        }
        let stored = ItemTemplate.jpMyNumberCard.serialize(["individualNumber": "123456789018"])
        XCTAssertEqual(stored.first { $0.name == "vaultpass:jp-my-number-card.individualNumber" }?.type, .hidden)
        XCTAssertFalse(ItemTemplate.isNationalNumberField("vaultpass:passport.expiry"))
    }

    func testSubtitlesNeverShowNationalNumbers() {
        let myNumber = item(.jpMyNumberCard, values: ["individualNumber": "123456789018", "expiry": "2031-04-01"])
        XCTAssertEqual(myNumber.richSubtitle, "2031-04-01")
        let rrn = item(.krResidentRegistrationCard, values: ["residentNumber": "900101-1234567"])
        XCTAssertNil(rrn.richSubtitle)
        let license = item(.krDriversLicense, values: ["residentNumber": "900101-1234567", "expiry": "2030-12-31"],
                           license: "11-22-333333-44")
        let subtitle = license.richSubtitle ?? ""
        XCTAssertEqual(subtitle, "••••3-44 · 2030-12-31")
        XCTAssertFalse(subtitle.contains("1234567"))
    }

    func testOldTemplateNamesStillRecognised() {
        let passport = [CustomField(name: "vaultpass:template", value: "passport", type: .text, linkedId: nil),
                        CustomField(name: "vaultpass:passport.expiry", value: "2030-01-01", type: .text, linkedId: nil)]
        XCTAssertEqual(ItemTemplate.parse(passport), .passport)
        XCTAssertEqual(ItemTemplate.passport.value("expiry", in: passport), "2030-01-01")
        let alias = [CustomField(name: "vaultpass:template", value: "Driver-License", type: .text, linkedId: nil)]
        XCTAssertEqual(ItemTemplate.parse(alias), .driversLicense)
    }

    func testExpiryDatesIncludeEveryValidityField() throws {
        let fields = ItemTemplate.jpMyNumberCard.serialize(["expiry": "2034-05-01", "certificateExpiry": "2029-05-01"])
        let dates = ItemTemplate.jpMyNumberCard.expiryDates(in: fields)
        XCTAssertEqual(dates.map(\.field.key), ["certificateExpiry", "expiry"])
        let now = try XCTUnwrap(ItemTemplate.date("2029-03-01"))
        XCTAssertTrue(ItemTemplate.jpMyNumberCard.expiresSoon(in: fields, now: now))
        let residence = ItemTemplate.jpResidenceCard.serialize(["stayExpiry": "2026-01-10", "expiry": "2030-01-10"])
        XCTAssertEqual(ItemTemplate.jpResidenceCard.expiryDates(in: residence).first?.field.key, "stayExpiry")
        XCTAssertEqual(ItemTemplate.passport.expiringSoonMonths, 6)
        XCTAssertEqual(ItemTemplate.jpDriversLicense.expiringSoonMonths, 3)
    }

    func testMyNumberNormalisationAndCheckDigit() {
        let format = DocumentNumberFormat.myNumber
        XCTAssertEqual(format.normalized("１２３４ ５６７８ ９０１８"), "123456789018")
        XCTAssertNil(format.warning(for: "1234-5678-9018"))
        XCTAssertNotNil(format.warning(for: "123456789019"))
        XCTAssertNotNil(format.warning(for: "12345"))
        XCTAssertNil(format.warning(for: ""))
    }

    func testResidenceCardAndJapaneseLicense() {
        XCTAssertEqual(DocumentNumberFormat.jpResidenceCard.normalized("ab 12345678 cd"), "AB12345678CD")
        XCTAssertNil(DocumentNumberFormat.jpResidenceCard.warning(for: "AB12345678CD"))
        XCTAssertNotNil(DocumentNumberFormat.jpResidenceCard.warning(for: "A12345678CD"))
        XCTAssertNil(DocumentNumberFormat.jpDriversLicense.warning(for: "1234 5678 9012"))
        XCTAssertNotNil(DocumentNumberFormat.jpDriversLicense.warning(for: "12345678901"))
    }

    func testOnlySeparatorsAreRemovedBeforeValidation() {
        XCTAssertEqual(DocumentNumberFormat.jpDriversLicense.normalized("123456789012X"), "123456789012X")
        XCTAssertNotNil(DocumentNumberFormat.jpDriversLicense.warning(for: "123456789012X"))
        XCTAssertEqual(DocumentNumberFormat.jpDriversLicense.normalized("１２３４-５６７８ ９０１２"), "123456789012")
        XCTAssertNotNil(DocumentNumberFormat.myNumber.warning(for: "1234.5678.9018"))
        XCTAssertNotNil(DocumentNumberFormat.krResidentNumber.warning(for: "900101-12345X67"))
        XCTAssertNotNil(DocumentNumberFormat.krDriversLicense.warning(for: "11-22-333333-4A"))
    }

    func testKoreanLicenseBothForms() {
        let format = DocumentNumberFormat.krDriversLicense
        XCTAssertEqual(format.normalized("112233333344"), "11-22-333333-44")
        XCTAssertEqual(format.normalized("서울 12-345678-90"), "서울-12-345678-90")
        XCTAssertNil(format.warning(for: "11-22-333333-44"))
        XCTAssertNil(format.warning(for: "서울 12-345678-90"))
        XCTAssertNotNil(format.warning(for: "11-22-3333"))
    }

    func testResidentNumberNeverRejectedOnCheckDigit() {
        let format = DocumentNumberFormat.krResidentNumber
        XCTAssertEqual(format.normalized("9001011234567"), "900101-1234567")
        // Numbers issued since October 2020 do not follow the old check digit; both endings pass.
        XCTAssertNil(format.warning(for: "201015-3123450"))
        XCTAssertNil(format.warning(for: "201015-3123459"))
        XCTAssertNotNil(format.warning(for: "901301-1234567"))
        XCTAssertNotNil(format.warning(for: "90010-1234567"))
    }

    func testPassportMachineReadableLine() {
        // ICAO Doc 9303 specimen.
        let line2 = "L898902C36UTO7408122F1204159ZE184226B<<<<<10"
        XCTAssertNil(DocumentNumberFormat.mrzLine.warning(for: line2))
        XCTAssertNotNil(DocumentNumberFormat.mrzLine.warning(for: "L898902C37UTO7408122F1204159ZE184226B<<<<<10"))
        XCTAssertNil(DocumentNumberFormat.mrzLine.warning(for: "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<"))
        XCTAssertNotNil(DocumentNumberFormat.mrzLine.warning(for: "P<UTO"))
    }

    func testNormalizingTouchesOnlyFormattedTemplateFields() {
        let template = ItemTemplate.jpResidenceCard
        let fields = [DraftCustomField(CustomField(name: template.prefix + "cardNumber", value: "ab12345678cd", type: .hidden, linkedId: nil)),
                      DraftCustomField(CustomField(name: template.prefix + "nationality", value: " vietnam ", type: .text, linkedId: nil))]
        let normalized = template.normalizing(fields)
        XCTAssertEqual(normalized[0].value, "AB12345678CD")
        XCTAssertEqual(normalized[1].value, " vietnam ")
        XCTAssertTrue(template.warnings(in: [CustomField(name: template.prefix + "cardNumber", value: "x", type: .hidden, linkedId: nil)])
            .keys.contains("cardNumber"))
    }
}
