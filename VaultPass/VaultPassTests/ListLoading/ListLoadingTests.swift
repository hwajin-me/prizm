import XCTest
@testable import VaultPass

final class ListLoadingTests: XCTestCase {
    func testPaneCacheEvictsLeastRecentlyUsedEntry() {
        var cache = ItemListPaneCache()
        let options = ItemListOptions()
        for index in 0..<8 {
            var input = ItemListInput()
            input.source.pane = .folder("\(index)")
            cache.store(ItemListSnapshot(input), options: options, generation: cache.generation)
        }
        XCTAssertNotNil(cache.snapshot(for: .folder("0"), options: options))
        var input = ItemListInput()
        input.source.pane = .folder("8")
        cache.store(ItemListSnapshot(input), options: options, generation: cache.generation)
        XCTAssertNotNil(cache.snapshot(for: .folder("0"), options: options))
        XCTAssertNil(cache.snapshot(for: .folder("1"), options: options))
    }

    func testPaneCacheRejectsStaleGenerationAndOptions() {
        var cache = ItemListPaneCache()
        var input = ItemListInput()
        input.source.pane = .allItems
        let snapshot = ItemListSnapshot(input)
        let generation = cache.generation
        cache.store(snapshot, options: input.options, generation: generation)
        XCTAssertNotNil(cache.snapshot(for: .allItems, options: input.options))
        var changed = input.options
        changed.descending = true
        XCTAssertNil(cache.snapshot(for: .allItems, options: changed))
        cache.removeAll()
        cache.store(snapshot, options: input.options, generation: generation)
        XCTAssertNil(cache.snapshot(for: .allItems, options: input.options))
    }

    func testCacheSeparatesPanesAndInvalidatesConfiguration() {
        var cache = ItemListPaneCache()
        var input = ItemListInput()
        input.source.pane = .favorites
        cache.store(ItemListSnapshot(input), options: input.options, generation: cache.generation)
        XCTAssertNil(cache.snapshot(for: .allItems, options: input.options))
        cache.configure(collections: [], organizations: [], revision: 7)
        XCTAssertNil(cache.snapshot(for: .favorites, options: input.options))
    }

    func testFirstBatchPreservesFilterAndBoundsWork() {
        var input = ItemListInput()
        input.source.items = (0..<200).map { index in
            VaultItem(id: "\(index)", name: "Item \(index)", isFavorite: false,
                      isDeleted: false, creationDate: .now, revisionDate: .now,
                      content: .secureNote(SecureNoteContent(notes: nil, customFields: [])))
        }
        XCTAssertEqual(input.firstBatch(limit: 40)?.source.items.count, 40)
        input.options.filter = .attachments
        XCTAssertEqual(input.firstBatch(limit: 40)?.source.items.count, 0)
        input.options.descending = true
        XCTAssertNil(input.firstBatch(limit: 40), "Reversed ordering must build the complete order first")
    }
}
