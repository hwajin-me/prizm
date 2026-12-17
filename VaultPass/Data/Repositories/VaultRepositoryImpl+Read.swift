import Foundation
import os.log

extension VaultRepositoryImpl {
    // MARK: - Read side

    func allItems() async throws -> [VaultItem] {
        _bySelection[.allItems] ?? []
    }

    /// One actor step: the items and their revision cannot come from different moments.
    func itemsSnapshot() async throws -> VaultItemsSnapshot {
        VaultItemsSnapshot(items: _bySelection[.allItems] ?? [], revision: itemsRevision)
    }

    func folders() async throws -> [Folder] {
        folderStore.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    func organizations() async throws -> [Organization] {
        organizationStore.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    func collections() async throws -> [OrgCollection] {
        collectionStore.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    func items(for collection: String) async throws -> [VaultItem] {
        _bySelection[.collection(collection)] ?? []
    }

    func items(for selection: SidebarSelection) async throws -> [VaultItem] {
        switch selection {
        case .newFolder, .newCollection:
            return []
        default:
            return _bySelection[selection] ?? []
        }
    }

    func searchItems(query: String, in selection: SidebarSelection) async throws -> [VaultItem] {
        try await search(VaultSearchQuery(query), in: selection, includeConcealed: false).items
    }

    func itemCounts() async throws -> [SidebarSelection: Int] {
        _counts
    }

    func itemDetail(id: String) async throws -> VaultItem {
        guard let item = items.first(where: { $0.id == id }) else {
            throw VaultError.itemNotFound(id)
        }
        return item
    }
}

// MARK: - Search

extension VaultRepositoryImpl: VaultSearchRepository {
    /// Takes a snapshot on the actor (copy-on-write, no copying here) and ranks it off the
    /// actor, so a keystroke never waits behind an edit or sync and an edit never waits behind
    /// a search. Cancelling the calling task (a newer keystroke) stops the ranking.
    func search(_ query: VaultSearchQuery, in selection: SidebarSelection,
                includeConcealed: Bool) async throws -> VaultSearchResults {
        let base = _bySelection[selection] ?? []
        return try await Self.rank(query, in: base, index: searchIndex, collections: collectionStore,
                                   includeConcealed: includeConcealed)
    }

    @concurrent
    private static func rank(_ query: VaultSearchQuery, in base: [VaultItem], index: VaultSearchIndex,
                             collections: [OrgCollection], includeConcealed: Bool) async throws -> VaultSearchResults {
        try Task.checkCancellation()
        let hidden = try includeConcealed
            ? VaultConcealedSearch.matches(query, in: base, collections: collections) : [:]
        return try index.search(query, in: base, concealedMatches: hidden)
    }
}
