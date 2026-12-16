import XCTest
@testable import Prizm

/// 5,000-item budgets for the paths a user feels: building the list, a search keystroke and
/// re-listing after one. Baselines are set in Xcode after the first run on the owner's Mac;
/// the assertions here check the work is reused, not only how long it takes.
@MainActor
final class LargeVaultPerformanceTests: XCTestCase {
    private static let count = 5_000

    private static let items: [VaultItem] = (0..<count).map { index in
        let date = Date(timeIntervalSince1970: 1_700_000_000 + Double(index) * 60)
        let fields = [CustomField(name: "Account \(index % 7)", value: "value \(index)", type: .text, linkedId: nil),
                      CustomField(name: "prizm:icon", value: "sf:star", type: .text, linkedId: nil)]
        return VaultItem(id: "item-\(index)", name: "Service \(index) \(["Mail", "Bank", "Shop", "Cloud"][index % 4])",
                         isFavorite: index % 10 == 0, isDeleted: false, creationDate: date, revisionDate: date,
                         content: .login(LoginContent(username: "user\(index)@example.com", password: "pw-\(index)",
                                                      uris: [LoginURI(uri: "https://service\(index).example.com/login", matchType: nil)],
                                                      totp: nil, notes: "note \(index)", customFields: fields)))
    }

    func testListBuildFor5000Items() {
        measure {
            let sections = ItemListBuilder.sections(for: Self.items, organizations: [], options: ItemListOptions())
            XCTAssertEqual(sections.reduce(0) { $0 + $1.rows.count }, Self.count)
        }
    }

    func testRebuildReusesRowsAcrossKeystrokes() {
        let cache = ItemListRowCache()
        cache.prepare(collections: [], configurationRevision: FieldIntegrations.revision, itemCount: Self.count)
        let first = ItemListBuilder.sections(for: Self.items, organizations: [], options: ItemListOptions(), cache: cache)
        XCTAssertEqual(cache.count, Self.count)
        measure {
            cache.prepare(collections: [], configurationRevision: FieldIntegrations.revision, itemCount: Self.count)
            let again = ItemListBuilder.resultSections(for: Self.items, organizations: [], filter: .all,
                                                       matches: [:], cache: cache)
            XCTAssertEqual(again.first?.rows.count, Self.count)
        }
        XCTAssertEqual(first.flatMap(\.rows).first { $0.id == "item-0" }?.subtitle,
                       ItemListRow(item: Self.items[0], orgName: nil).subtitle)
    }

    func testRowCacheDropsRowsWhenPermissionsOrSettingsChange() {
        let cache = ItemListRowCache()
        cache.prepare(collections: [], configurationRevision: 1, itemCount: 10)
        _ = ItemListBuilder.sections(for: Array(Self.items.prefix(10)), cache: cache)
        XCTAssertEqual(cache.count, 10)
        cache.prepare(collections: [], configurationRevision: 2, itemCount: 10)
        XCTAssertEqual(cache.count, 0, "field settings change symbols and icons")

        _ = ItemListBuilder.sections(for: Array(Self.items.prefix(10)), cache: cache)
        let renamed = VaultItem(id: "item-0", name: "Renamed", isFavorite: false, isDeleted: false,
                                creationDate: Self.items[0].creationDate, revisionDate: Self.items[0].revisionDate,
                                content: Self.items[0].content)
        XCTAssertNil(cache.row(for: renamed, orgName: nil), "a changed item is rebuilt")
        XCTAssertNotNil(cache.row(for: Self.items[1], orgName: nil))
        XCTAssertNil(cache.row(for: Self.items[1], orgName: "Team"), "the organization name is part of the row")
    }

    func testSearchIndexBuildAndKeystrokesFor5000Items() throws {
        var index = VaultSearchIndex()
        measure {
            index = VaultSearchIndex()
            index.rebuild(items: Self.items, folders: [], collections: [], organizations: [])
        }
        // A keystroke after the index exists: no rebuild, only matching.
        let refolded = index.rebuild(items: Self.items, folders: [], collections: [], organizations: [])
        XCTAssertEqual(refolded, 0, "unchanged items are not folded again")
        for query in ["s", "se", "ser", "serv", "service 42"] {
            let results = try index.search(VaultSearchQuery(query), in: Self.items)
            XCTAssertFalse(results.items.isEmpty, query)
        }
    }

    func testSearchKeystrokeFor5000Items() throws {
        var index = VaultSearchIndex()
        index.rebuild(items: Self.items, folders: [], collections: [], organizations: [])
        measure {
            for query in ["b", "ba", "ban", "bank", "bank 4"] {
                _ = try? index.search(VaultSearchQuery(query), in: Self.items)
            }
        }
    }
}
