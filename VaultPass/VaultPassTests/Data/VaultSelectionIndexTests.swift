import XCTest
@testable import VaultPass

/// Incremental sidebar index updates must always equal a full rebuild.
final class VaultSelectionIndexTests: XCTestCase {

    /// SplitMix64, so a failing sequence can be replayed from its seed.
    private struct SeededGenerator: RandomNumberGenerator {
        var state: UInt64
        mutating func next() -> UInt64 {
            state &+= 0x9E37_79B9_7F4A_7C15
            var z = state
            z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
            z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
            return z ^ (z >> 31)
        }
    }

    private let folders = [Folder(id: "f1", name: "Work"), Folder(id: "f2", name: "Home")]
    private let collections = [OrgCollection(id: "c1", organizationId: "o1", name: "Ops"),
                               OrgCollection(id: "c2", organizationId: "o1", name: "Dev"),
                               OrgCollection(id: "c3", organizationId: "o2", name: "Finance")]
    private let organizations = [Organization(id: "o1", name: "Acme", role: .user)]
    // Equal names in different case, accents, scripts and an empty name exercise the tie-break.
    private let names = ["alpha", "Alpha", "ALPHA", "beta", "Ölberg", "olberg", "zeta", "국민", "カード", ""]

    private func randomItem(_ id: String, using rng: inout SeededGenerator) -> VaultItem {
        let name = names.randomElement(using: &rng)!
        let content: ItemContent
        switch Int.random(in: 0..<4, using: &rng) {
        case 0:
            content = .login(LoginContent(username: "u", password: nil, uris: [],
                                          totp: Bool.random(using: &rng) ? "JBSWY3DPEHPK3PXP" : nil,
                                          notes: nil, customFields: []))
        case 1:
            content = .card(CardContent(cardholderName: nil, brand: nil, number: nil, expMonth: nil, expYear: nil,
                                        code: nil, notes: nil, customFields: []))
        case 2:
            content = .secureNote(SecureNoteContent(notes: nil,
                                                    customFields: ItemTemplate.bankAccount.serialize(["bankName": "B"])))
        default:
            content = .sshKey(SSHKeyContent(privateKey: nil, publicKey: nil, keyFingerprint: nil, notes: nil, customFields: []))
        }
        let shared = Bool.random(using: &rng)
        let collectionIds = shared ? ["c1", "c2", "c3", "orphan"].filter { _ in Bool.random(using: &rng) } : []
        return VaultItem(id: id, name: name, isFavorite: Bool.random(using: &rng),
                         isDeleted: Int.random(in: 0..<5, using: &rng) == 0,
                         creationDate: Date(timeIntervalSince1970: 0), revisionDate: Date(timeIntervalSince1970: 0),
                         content: content, folderId: [nil, "f1", "f2", "missing"].randomElement(using: &rng)!,
                         organizationId: shared ? ["o1", "o2", "o3"].randomElement(using: &rng)! : nil,
                         collectionIds: collectionIds)
    }

    private func fullIndex(_ items: [VaultItem]) -> VaultSelectionIndex {
        var index = VaultSelectionIndex()
        index.rebuild(items: items, folders: folders, collections: collections, organizations: organizations)
        return index
    }

    func testRandomEditSequencesMatchAFullRebuild() {
        for seed in UInt64(1)...25 {
            var rng = SeededGenerator(state: seed)
            var nextID = 0
            func newID() -> String { nextID += 1; return "item-\(nextID)" }
            var items = (0..<30).map { _ in randomItem(newID(), using: &rng) }
            var incremental = fullIndex(items)
            for step in 0..<150 {
                var changed: [String] = []
                for _ in 0..<Int.random(in: 1...3, using: &rng) {
                    switch Int.random(in: 0..<6, using: &rng) {
                    case 0:
                        let item = randomItem(newID(), using: &rng)
                        items.append(item)
                        changed.append(item.id)
                    case 1 where !items.isEmpty:
                        let removed = items.remove(at: Int.random(in: items.indices, using: &rng))
                        changed.append(removed.id)
                    case 2 where !items.isEmpty:
                        let index = Int.random(in: items.indices, using: &rng)
                        items[index] = randomItem(items[index].id, using: &rng)
                        changed.append(items[index].id)
                    case 3 where !items.isEmpty:
                        let index = Int.random(in: items.indices, using: &rng)
                        items[index] = items[index].with(isFavorite: !items[index].isFavorite)
                        changed.append(items[index].id)
                    case 4 where !items.isEmpty:
                        let index = Int.random(in: items.indices, using: &rng)
                        items[index] = items[index].with(isDeleted: !items[index].isDeleted)
                        changed.append(items[index].id)
                    case 5 where !items.isEmpty:
                        let index = Int.random(in: items.indices, using: &rng)
                        items[index] = items[index].with(folderId: .some(["f1", "f2", nil].randomElement(using: &rng)!),
                                                         collectionIds: ["c1", "orphan"].filter { _ in Bool.random(using: &rng) })
                        changed.append(items[index].id)
                    default:
                        break
                    }
                }
                incremental.apply(changedIDs: changed, in: items)
                let expected = fullIndex(items)
                XCTAssertEqual(incremental.bySelection, expected.bySelection, "seed \(seed) step \(step)")
                XCTAssertEqual(incremental.counts, expected.counts, "seed \(seed) step \(step)")
                if incremental.bySelection != expected.bySelection { return }
            }
        }
    }

    func testApplyReportsOnlyRealChanges() {
        let item = VaultItem(id: "a", name: "A", isFavorite: false, isDeleted: false, creationDate: Date(),
                             revisionDate: Date(), content: .secureNote(SecureNoteContent(notes: nil, customFields: [])))
        var index = fullIndex([item])
        XCTAssertTrue(index.apply(changedIDs: ["a"], in: [item]).isEmpty)
        let favorite = item.with(isFavorite: true)
        XCTAssertEqual(index.apply(changedIDs: ["a"], in: [favorite]).map(\.id), ["a"])
        XCTAssertEqual(index.bySelection[.favorites]?.map(\.id), ["a"])
        let removed = index.apply(changedIDs: ["a"], in: [])
        XCTAssertEqual(removed.count, 1)
        XCTAssertNil(removed.first?.item)
        XCTAssertEqual(index.counts[.allItems], 0)
    }

    func testOrphanCollectionDisappearsWithItsLastItem() {
        let item = VaultItem(id: "a", name: "A", isFavorite: false, isDeleted: false, creationDate: Date(),
                             revisionDate: Date(), content: .secureNote(SecureNoteContent(notes: nil, customFields: [])),
                             organizationId: "o1", collectionIds: ["orphan"])
        var index = fullIndex([item])
        XCTAssertEqual(index.counts[.collection("orphan")], 1)
        index.apply(changedIDs: ["a"], in: [item.with(collectionIds: [])])
        XCTAssertNil(index.bySelection[.collection("orphan")])
        XCTAssertNil(index.counts[.collection("orphan")])
        XCTAssertEqual(index.counts[.collection("c1")], 0, "fetched collections stay, empty")
    }

    func testSingleEditIsCheaperThanARebuildAtFiveThousandItems() {
        var rng = SeededGenerator(state: 42)
        let items = (0..<5_000).map { randomItem("item-\($0)", using: &rng) }
        var index = VaultSelectionIndex()
        let clock = ContinuousClock()
        let rebuild = clock.measure {
            index.rebuild(items: items, folders: folders, collections: collections, organizations: organizations)
        }
        var edited = items
        edited[2_500] = edited[2_500].with(isFavorite: !edited[2_500].isFavorite)
        let update = clock.measure { index.apply(changedIDs: [edited[2_500].id], in: edited) }
        XCTAssertLessThan(update * 5, rebuild, "an edit must not cost a rebuild")
        XCTAssertEqual(index.bySelection, fullIndex(edited).bySelection)
    }
}
