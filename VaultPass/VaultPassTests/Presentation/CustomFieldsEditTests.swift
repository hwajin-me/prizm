import XCTest
@testable import VaultPass

final class CustomFieldsEditTests: XCTestCase {
    func testInvalidValueSurvivesRenameAndSave() {
        var field = DraftCustomField(name: "Amount", type: .text)
        field.kind = .currency
        field.value = "12oops USD"
        var draft = CustomFieldSectionDraft([field])
        draft.renameField(0, to: "Renamed")
        let restored = CustomFieldSectionDraft(draft.fields())
        XCTAssertEqual(restored.entries[0].field.canonicalValue, "12oops USD")
        XCTAssertNotNil(restored.entries[0].field.kind?.validationMessage("12oops USD"))
    }

    func testChoiceAndCountryRoundTrip() {
        var field = DraftCustomField(name: "Choice", type: .text)
        field.kind = .choice
        field.choices = ["First", "Second"]
        field.country = "KR"
        let restored = CustomFieldSectionDraft(CustomFieldSectionDraft([field]).fields())
        XCTAssertEqual(restored.entries[0].field.choices, field.choices)
        XCTAssertEqual(restored.entries[0].field.country, "KR")
    }

    func testDuplicatedSecretRetainsConcealment() {
        var secret = DraftCustomField(name: "PIN", type: .hidden)
        secret.kind = .pin
        secret.value = "1234"
        var draft = CustomFieldSectionDraft([secret])
        let section = draft.addSection(named: "Private")!
        draft.assign(0, to: section)
        draft.duplicateSection(section)
        let copy = draft.entries.first { $0.section == 1 }!.field
        XCTAssertEqual(copy.type, .hidden)
        XCTAssertEqual(copy.kind, .pin)
    }
}
