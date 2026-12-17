import XCTest
@testable import VaultPass

final class ItemTagsTests: XCTestCase {

    private func field(_ name: String, _ value: String?, _ type: CustomFieldType = .text) -> CustomField {
        CustomField(name: name, value: value, type: type, linkedId: nil)
    }

    private func note(_ id: String, tags: String?, deleted: Bool = false, extra: [CustomField] = []) -> VaultItem {
        let fields = extra + (tags.map { [field("Tags", $0)] } ?? [])
        return VaultItem(id: id, name: id, isFavorite: false, isDeleted: deleted, creationDate: .now, revisionDate: .now,
                         content: .secureNote(SecureNoteContent(notes: nil, customFields: fields)))
    }

    // MARK: - Reading

    func testTagsAreTrimmedSplitAndDeduplicatedIgnoringCase() {
        let item = note("1", tags: " Work, home ,,work , Work / Clients,/ ")
        XCTAssertEqual(ItemTags.tags(of: item), ["Work", "home", "Work/Clients"])
    }

    func testTheFieldNameIgnoresCaseButHiddenFieldsAreNotTags() {
        XCTAssertEqual(ItemTags.tags(in: [field("tags", "a"), field("TAGS", "b, A")]), ["a", "b"])
        XCTAssertEqual(ItemTags.tags(in: [field("Tags", "secret", .hidden)]), [])
        XCTAssertEqual(ItemTags.tags(in: [field("Tag", "a"), field("Tags", nil)]), [])
    }

    func testTheImporterFormatReadsBack() {
        // CredentialImportApplier joins source tags with ", ".
        XCTAssertEqual(ItemTags.tags(in: [field("Tags", ["Finance", "Work/Clients"].joined(separator: ", "))]),
                       ["Finance", "Work/Clients"])
    }

    // MARK: - Writing

    func testSettingKeepsOtherFieldsAndTheTagFieldsPlace() {
        let fields = [field("A", "1"), field("tags", "old"), field("B", "2"), field("Tags", "more")]
        let result = ItemTags.setting(["Work", " work", "Home "], in: fields)
        XCTAssertEqual(result, [field("A", "1"), field("tags", "Work, Home"), field("B", "2")])
    }

    func testSettingAppendsTheFieldWhenMissing() {
        XCTAssertEqual(ItemTags.setting(["Work"], in: [field("A", "1")]), [field("A", "1"), field("Tags", "Work")])
    }

    func testSettingNoTagsRemovesTheFieldOnly() {
        let hidden = field("Tags", "kept", .hidden)
        XCTAssertEqual(ItemTags.setting([], in: [field("A", "1"), field("Tags", "x"), hidden]), [field("A", "1"), hidden])
        XCTAssertEqual(ItemTags.setting(["", " / "], in: [field("Tags", "x")]), [])
    }

    func testSettingThenReadingRoundTrips() {
        let tags = ["Work/Clients", "Home"]
        XCTAssertEqual(ItemTags.tags(in: ItemTags.setting(tags, in: [])), tags)
    }

    // MARK: - Filtering

    func testATagCoversTagsNestedUnderIt() {
        let item = note("1", tags: "Work/Clients/Acme")
        XCTAssertTrue(ItemTags.item(item, hasTag: "work"))
        XCTAssertTrue(ItemTags.item(item, hasTag: "Work/Clients"))
        XCTAssertFalse(ItemTags.item(item, hasTag: "Wor"))
        XCTAssertFalse(ItemTags.item(item, hasTag: "Clients"))
    }

    // MARK: - Tree

    func testTreeNestsSortsAndCountsEachItemOnce() {
        let tree = ItemTags.tree(of: [
            note("1", tags: "Work/Clients, Work"),
            note("2", tags: "work/Internal"),
            note("3", tags: "Home"),
            note("4", tags: "Zoo, alpha"),
            note("5", tags: "Work", deleted: true),
            note("6", tags: nil),
        ])
        XCTAssertEqual(tree.map(\.name), ["alpha", "Home", "Work", "Zoo"])
        let work = try? XCTUnwrap(tree.first { $0.name == "Work" })
        XCTAssertEqual(work?.count, 2, "item 1 has two Work tags but counts once; the trashed item not at all")
        XCTAssertEqual(work?.children.map(\.path), ["Work/Clients", "Work/Internal"], "the first spelling of a parent wins")
        XCTAssertEqual(work?.children.map(\.count), [1, 1])
        XCTAssertEqual(work?.allPaths, ["Work", "Work/Clients", "Work/Internal"])
    }

    func testAParentExistsWithoutItsOwnItems() {
        let tree = ItemTags.tree(of: [note("1", tags: "A/B/C")])
        XCTAssertEqual(tree.first?.path, "A")
        XCTAssertEqual(tree.first?.children.first?.children.first?.path, "A/B/C")
        XCTAssertEqual(tree.first?.count, 1)
    }

    func testNoTagsGiveAnEmptyTree() {
        XCTAssertTrue(ItemTags.tree(of: [note("1", tags: nil), note("2", tags: " , ")]).isEmpty)
    }

    @MainActor func testTagSelectionsAreDistinctAndNamed() {
        XCTAssertEqual(SidebarSelection.tag("Work"), .tag("Work"))
        XCTAssertNotEqual(SidebarSelection.tag("Work"), .tag("Home"))
        XCTAssertNotEqual(SidebarSelection.tag("trash"), .trash)
        XCTAssertEqual(Set([SidebarSelection.tag("Work"), .tag("Work"), .folder("Work")]).count, 2)
        XCTAssertEqual(SidebarSelection.tag("Work/Clients").displayName, "Work/Clients")
    }
}

final class HiddenSidebarCategoriesTests: XCTestCase {

    func testOlderSettingsWithoutTheKeyDecodeWithNothingHidden() throws {
        let decoded = try JSONDecoder().decode(AppSettings.self, from: Data(#"{"theme":"blue"}"#.utf8))
        XCTAssertTrue(decoded.hiddenSidebarCategories.isEmpty)
        XCTAssertNoThrow(try decoded.validate())
    }

    func testMalformedValuesAreDroppedAndNewerKeysKept() throws {
        let json = #"{"hiddenSidebarCategories":["favorites","type.login","template.bank-account","type.future","My Bank <x>",""]}"#
        let decoded = try JSONDecoder().decode(AppSettings.self, from: Data(json.utf8))
        XCTAssertEqual(decoded.hiddenSidebarCategories,
                       ["favorites", "type.login", "template.bank-account", "type.future"])
        XCTAssertNoThrow(try decoded.validate())
    }

    func testAWrongTypeDoesNotRejectThePayload() throws {
        let decoded = try JSONDecoder().decode(AppSettings.self, from: Data(#"{"hiddenSidebarCategories":"tags","theme":"rose"}"#.utf8))
        XCTAssertTrue(decoded.hiddenSidebarCategories.isEmpty)
        XCTAssertEqual(decoded.theme, "rose")
    }

    func testRoundTripEncodesSortedUnderTheSyncedKey() throws {
        var settings = AppSettings()
        settings.hiddenSidebarCategories = ["tags", "favorites"]
        let data = try JSONEncoder().encode(settings)
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertEqual(object["hiddenSidebarCategories"] as? [String], ["favorites", "tags"])
        XCTAssertEqual(try JSONDecoder().decode(AppSettings.self, from: data), settings)
    }

    func testValidateRejectsFreeText() {
        var settings = AppSettings()
        settings.hiddenSidebarCategories = ["Work Folder"]
        XCTAssertThrowsError(try settings.validate())
    }

    func testKeysCoverEveryHideableCategoryAndOnlyThose() {
        XCTAssertEqual(HiddenSidebarCategories.key(for: .type(.login)), "type.login")
        XCTAssertEqual(HiddenSidebarCategories.key(for: .template(.bankAccount)), "template.bank-account")
        XCTAssertEqual(HiddenSidebarCategories.key(for: .tag("Work")), HiddenSidebarCategories.tags)
        for selection: SidebarSelection in [.allItems, .trash, .folder("f"), .collection("c"), .organization("o")] {
            XCTAssertNil(HiddenSidebarCategories.key(for: selection))
        }
        let all = HiddenSidebarCategories.all
        XCTAssertEqual(Set(all).count, all.count)
        XCTAssertEqual(all.count, 4 + ItemType.allCases.count + ItemTemplate.allCases.count + 1)
        XCTAssertTrue(all.allSatisfy(HiddenSidebarCategories.isKey))
    }

    func testIsHiddenFollowsTheSet() {
        XCTAssertTrue(HiddenSidebarCategories.isHidden(.tag("Work"), in: ["tags"]))
        XCTAssertFalse(HiddenSidebarCategories.isHidden(.allItems, in: Set(HiddenSidebarCategories.all)))
    }
}
