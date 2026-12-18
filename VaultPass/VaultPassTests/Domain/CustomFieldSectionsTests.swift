import XCTest
@testable import VaultPass

/// Custom field sections: the stored format, reading with fallbacks, edits that keep
/// membership, and the detail pane's grouping.
@MainActor
final class CustomFieldSectionsTests: XCTestCase {
    private func field(_ name: String, _ value: String? = "v", _ type: CustomFieldType = .text) -> CustomField {
        CustomField(name: name, value: value, type: type, linkedId: nil)
    }
    private func storage(_ value: String) -> CustomField { field(CustomFieldSections.fieldName, value) }
    private func drafts(_ fields: [CustomField]) -> [DraftCustomField] { fields.map(DraftCustomField.init) }
    /// Section name of each non-storage field, by name ("-" when ungrouped).
    private func membership(_ fields: [DraftCustomField]) -> [String] {
        let layout = CustomFieldSections.layout(fields.map(\.customField))
        return fields.indices.filter { $0 != layout.storage }.map { index in
            "\(fields[index].name)=\(layout.member[index].map { layout.names[$0] } ?? "-")"
        }
    }

    func testLegacySectionsStorageIsRecognized() {
        let legacy = field(LegacyNames.field(CustomFieldSections.fieldName), "{}")
        XCTAssertEqual(CustomFieldSections.storageIndex(in: [legacy]), 0)
        XCTAssertEqual(CustomFieldSections.storageIndex(in: drafts([legacy])), 0)
    }

    func testColonNamesAreNotInventedSectionsWithoutMetadata() {
        let fields = [field("Bank: PIN"), field("Work: ID")]
        let groups = CustomFieldsSection.groups(fields, configuration: FieldIntegrationSettings()).groups
        XCTAssertEqual(groups.map(\.title), ["Custom Fields"])
        XCTAssertEqual(groups.first?.fields.map(\.name), ["Bank: PIN", "Work: ID"])
    }

    // MARK: Format

    func testEncodingRoundTripsAndIsStable() throws {
        let sections = CustomFieldSections(sections: [
            .init(name: "Bank / Card", fields: [.init(name: "Account", occurrence: 0), .init(name: "PIN", occurrence: 1)]),
            .init(name: "", fields: []),
        ])
        let text = sections.encoded()
        XCTAssertEqual(text, #"{"sections":[{"fields":[{"field":"Account"},{"field":"PIN","n":1}],"name":"Bank / Card"},{"fields":[],"name":""}],"v":2}"#)
        XCTAssertEqual(try CustomFieldSections.decode(text), sections)
    }

    func testUnknownKeysAreIgnoredAndBadReferencesDropped() throws {
        let decoded = try CustomFieldSections.decode(#"{"v":1,"x":true,"sections":[{"name":"A","color":"red","fields":[{"field":"F","n":-1},{"field":"G"}]},{"name":"B"}]}"#)
        XCTAssertEqual(decoded.sections.map(\.name), ["A", "B"])
        XCTAssertEqual(decoded.sections[0].fields, [.init(name: "G", occurrence: 0)])
    }

    func testUnreadableValuesAreRefused() {
        XCTAssertThrowsError(try CustomFieldSections.decode("not json")) { XCTAssertEqual($0 as? CustomFieldSections.ReadProblem, .malformed) }
        XCTAssertThrowsError(try CustomFieldSections.decode(#"{"sections":[]}"#)) { XCTAssertEqual($0 as? CustomFieldSections.ReadProblem, .malformed) }
        XCTAssertThrowsError(try CustomFieldSections.decode(#"{"v":3,"sections":[]}"#)) {
            XCTAssertEqual($0 as? CustomFieldSections.ReadProblem, .unsupportedVersion(3))
        }
        let huge = #"{"v":1,"sections":[{"name":""# + String(repeating: "a", count: CustomFieldSections.maximumBytes) + #""}]}"#
        XCTAssertThrowsError(try CustomFieldSections.decode(huge)) { XCTAssertEqual($0 as? CustomFieldSections.ReadProblem, .tooLarge) }
    }

    // MARK: Reading

    func testLayoutResolvesNamesAndOccurrences() {
        let fields = [field("PIN"), field("Account"), storage(#"{"v":1,"sections":[{"name":"Bank","fields":[{"field":"PIN","n":1},{"field":"Account"},{"field":"Gone"}]},{"name":"Other","fields":[{"field":"Account"},{"field":"PIN"}]}]}"#),
                      field("PIN")]
        let layout = CustomFieldSections.layout(fields)
        XCTAssertNil(layout.problem)
        XCTAssertEqual(layout.storage, 2)
        XCTAssertEqual(layout.names, ["Bank", "Other"])
        // The second PIN and Account are in Bank; Account claimed again by Other stays in Bank.
        XCTAssertEqual(layout.member, [1, 0, nil, 0])
    }

    func testCorruptValueLeavesEveryFieldUngroupedAndIsKeptUntilSectionsChange() {
        let fields = drafts([field("A"), storage("{broken"), field("B")])
        let layout = CustomFieldSections.layout(fields.map(\.customField))
        XCTAssertEqual(layout.problem, .malformed)
        XCTAssertEqual(layout.member, [nil, nil, nil])
        var draft = CustomFieldSectionDraft(fields)
        draft.renameField(0, to: "A2")
        XCTAssertEqual(draft.fields()[1].value, "{broken", "Renaming a field does not replace what could not be read")
        draft.addSection(named: "New")
        draft.assign(2, to: 0)
        XCTAssertEqual(membership(draft.fields()), ["A2=-", "B=New"])
    }

    func testTheSectionsFieldIsHiddenFromCustomFields() {
        let fields = [field("A"), storage("{}"), field(CustomFieldSections.fieldName, "x", .hidden)]
        XCTAssertEqual(ItemMetadata.reservedIndices(in: fields, configuration: FieldIntegrationSettings()), [1])
        XCTAssertEqual(CustomFieldsSection.visibleFields(fields, configuration: FieldIntegrationSettings()).map(\.type), [.text, .hidden])
        XCTAssertNotNil(FieldIntegrationSettings().renameProblem(.icon, to: CustomFieldSections.fieldName))
    }

    // MARK: Editing

    private func grouped() -> [DraftCustomField] {
        var draft = CustomFieldSectionDraft(drafts([field("PIN"), field("Account"), field("PIN"), field("Note")]))
        draft.addSection(named: "Bank")
        draft.addSection(named: "Work")
        draft.assign(1, to: 0)
        draft.assign(2, to: 0)
        draft.assign(3, to: 1)
        return draft.fields()
    }

    func testAddingSectionsStoresThemAndNoSectionsRemovesTheField() {
        let fields = grouped()
        XCTAssertEqual(fields.last?.name, CustomFieldSections.fieldName)
        XCTAssertEqual(membership(fields), ["PIN=-", "Account=Bank", "PIN=Bank", "Note=Work"])
        var draft = CustomFieldSectionDraft(fields)
        draft.deleteSection(0)
        draft.deleteSection(0)
        XCTAssertFalse(draft.fields().contains { $0.name == CustomFieldSections.fieldName })
        XCTAssertEqual(draft.fields().map(\.name), ["PIN"])
    }

    func testRenamingFieldsKeepsMembershipAcrossDuplicateNames() {
        var draft = CustomFieldSectionDraft(grouped())
        // The first PIN becomes Account: the grouped PIN is now the only PIN, and Account occurs twice.
        draft.renameField(0, to: "Account")
        XCTAssertEqual(membership(draft.fields()), ["Account=-", "Account=Bank", "PIN=Bank", "Note=Work"])
        draft.setField(3, DraftCustomField(CustomField(name: "Memo", value: "x", type: .text, linkedId: nil)))
        XCTAssertEqual(membership(draft.fields()), ["Account=-", "Account=Bank", "PIN=Bank", "Memo=Work"])
    }

    func testReorderingAndDeletingFieldsKeepMembership() {
        var draft = CustomFieldSectionDraft(grouped())
        draft.swapFields(0, 2)
        XCTAssertEqual(membership(draft.fields()), ["PIN=Bank", "Account=Bank", "PIN=-", "Note=Work"])
        draft.removeField(0)
        XCTAssertEqual(membership(draft.fields()), ["Account=Bank", "PIN=-", "Note=Work"])
        let reread = CustomFieldSectionDraft(draft.fields())
        XCTAssertEqual(membership(reread.fields()), ["Account=Bank", "PIN=-", "Note=Work"])
    }

    func testSectionsRenameReorderAndDelete() {
        var draft = CustomFieldSectionDraft(grouped())
        draft.renameSection(1, to: "Office")
        draft.moveSection(1, to: 0)
        XCTAssertEqual(draft.sections, ["Office", "Bank"])
        XCTAssertEqual(membership(draft.fields()), ["PIN=-", "Account=Bank", "PIN=Bank", "Note=Office"])
        draft.deleteSection(0)
        XCTAssertEqual(draft.sections, ["Bank"])
        XCTAssertEqual(membership(draft.fields()), ["PIN=-", "Account=Bank", "PIN=Bank"])
        XCTAssertEqual(draft.nextSectionName(), "Section")
        draft.addSection()
        XCTAssertEqual(draft.nextSectionName(), "Section 2")
    }

    func testDeletingSectionRemovesValuesAndRemapsSurvivingDuplicates() {
        var draft = CustomFieldSectionDraft(grouped())
        draft.deleteSection(0)
        XCTAssertEqual(draft.sections, ["Work"])
        XCTAssertEqual(draft.fields().filter { $0.name != CustomFieldSections.fieldName }.map(\.customField),
                       [field("PIN"), field("Note")])
        XCTAssertEqual(membership(CustomFieldSectionDraft(draft.fields()).fields()), ["PIN=-", "Note=Work"])
        let unchanged = draft
        draft.deleteSection(-1)
        draft.deleteSection(1)
        XCTAssertEqual(draft, unchanged)
    }

    func testDeletingSectionPreservesTagsMetadataAndTemplateFields() {
        let configuration = FieldIntegrationSettings()
        let protected = [field("Tags", "keep")]
            + ItemTemplate.bankAccount.serialize(["accountNumber": "1234"], configuration: configuration)
        let source = [field("User", "secret")] + protected
        let metadata = CustomFieldSections(sections: [
            .init(name: "Delete", fields: source.map { .init(name: $0.name, occurrence: 0) }),
        ])
        var draft = CustomFieldSectionDraft(drafts(source + [storage(metadata.encoded())]))
        draft.deleteSection(0, configuration: configuration)
        XCTAssertEqual(draft.fields().map(\.customField), protected)
    }

    func testNewFieldsJoinTheirSectionAndUngroupedEditsChangeNothing() {
        var draft = CustomFieldSectionDraft(grouped())
        draft.appendField(DraftCustomField(name: "Text", type: .text), section: 1)
        XCTAssertEqual(membership(draft.fields()), ["PIN=-", "Account=Bank", "PIN=Bank", "Note=Work", "Text=Work"])
        let plain = drafts([field("A"), field("B")])
        var untouched = CustomFieldSectionDraft(plain)
        untouched.renameField(0, to: "C")
        XCTAssertEqual(untouched.fields().map(\.name), ["C", "B"], "No sections field appears for an item without sections")
    }

    /// Saving and reading share one limit: a layout the editor accepts always reads back.
    func testALayoutTooLargeToReadBackIsRefused() {
        XCTAssertTrue(CustomFieldSections.fits(String(repeating: "a", count: CustomFieldSections.maximumBytes)))
        XCTAssertFalse(CustomFieldSections.fits(String(repeating: "a", count: CustomFieldSections.maximumBytes + 1)))
        let names = (0..<200).map { String(repeating: "n", count: 90) + "\($0)" }
        var draft = CustomFieldSectionDraft(drafts(names.map { field($0) }))
        draft.addSection(named: "Big")
        for index in 0..<100 { draft.assign(index, to: 0) }
        XCTAssertTrue(draft.fitsStorage)
        let accepted = draft.fields()
        XCTAssertNil(CustomFieldSections.layout(accepted.map(\.customField)).problem)
        for index in 100..<200 { draft.assign(index, to: 0) }
        XCTAssertFalse(draft.fitsStorage, "The editor refuses this change and keeps `accepted`")
        XCTAssertTrue(CustomFieldSectionDraft(drafts([field("A")])).fitsStorage)
    }

    // MARK: Detail

    func testDetailGroupsFollowTheSavedOrder() {
        var draft = CustomFieldSectionDraft(grouped())
        draft.addSection(named: "Empty")
        draft.addSection(named: "  ")
        draft.appendField(DraftCustomField(name: "Untitled field", type: .text), section: 3)
        draft.moveSection(1, to: 0)
        let fields = draft.fields().map(\.customField)
        let result = CustomFieldsSection.groups(fields, configuration: FieldIntegrationSettings())
        XCTAssertNil(result.problem)
        XCTAssertEqual(result.groups.map(\.title), ["Custom Fields", "Work", "Bank", CustomFieldSections.untitledName])
        XCTAssertEqual(result.groups.map { $0.fields.map(\.name) }, [["PIN"], ["Note"], ["Account", "PIN"], ["Untitled field"]])
        let corrupt = CustomFieldsSection.groups([field("A"), storage("[]")], configuration: FieldIntegrationSettings())
        XCTAssertEqual(corrupt.problem, .malformed)
        XCTAssertEqual(corrupt.groups.map(\.title), ["Custom Fields"])
    }

    // MARK: Edit sheet helpers

    func testSectionDragPayloadAndTagTokens() {
        XCTAssertEqual(CustomFieldsEditSection.draggedSection("vaultpass-custom-field-section:2"), 2)
        XCTAssertNil(CustomFieldsEditSection.draggedSection("2"))
        XCTAssertEqual(ItemMetadataEditSection.adding(" work, Home ,,WORK\nbank", to: ["home"]), ["home", "work", "bank"])
        let fields = drafts([field("A"), field("tags", "x, y"), field("B")])
        XCTAssertEqual(CustomFieldsEditSection.tagIndices(fields), [1], "The Tags field edits in Item Metadata only")
    }
}
