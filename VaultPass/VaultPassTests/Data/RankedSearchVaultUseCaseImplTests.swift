import XCTest
@testable import VaultPass

@MainActor
final class RankedSearchVaultUseCaseImplTests: XCTestCase {

    private actor StubRepository: VaultSearchRepository {
        private(set) var calls: [(query: VaultSearchQuery, selection: SidebarSelection, includeConcealed: Bool)] = []
        let results: VaultSearchResults

        init(results: VaultSearchResults) { self.results = results }

        func search(_ query: VaultSearchQuery, in selection: SidebarSelection,
                    includeConcealed: Bool) async throws -> VaultSearchResults {
            calls.append((query, selection, includeConcealed))
            return results
        }
    }

    private let item = VaultItem(id: "1", name: "GitHub", isFavorite: false, isDeleted: false,
                                 creationDate: Date(), revisionDate: Date(),
                                 content: .secureNote(SecureNoteContent(notes: nil, customFields: [])))

    func testExecuteNeverIncludesConcealedValues() async throws {
        let repository = StubRepository(results: VaultSearchResults(items: [item]))
        let sut = RankedSearchVaultUseCaseImpl(repository: repository)
        let items = try await sut.execute(query: "git", in: .favorites)
        XCTAssertEqual(items.map(\.id), ["1"])
        let calls = await repository.calls
        XCTAssertEqual(calls.count, 1)
        XCTAssertEqual(calls.first?.query, VaultSearchQuery("git"))
        XCTAssertEqual(calls.first?.selection, .favorites)
        XCTAssertEqual(calls.first?.includeConcealed, false)
    }

    func testSearchForwardsTheOptionAndMatches() async throws {
        let match = VaultSearchMatch(field: nil, inHiddenField: true)
        let repository = StubRepository(results: VaultSearchResults(items: [item], matches: ["1": match]))
        let sut = RankedSearchVaultUseCaseImpl(repository: repository)
        let results = try await sut.search("hunter2 type:login", in: .allItems, includeConcealed: true)
        XCTAssertEqual(results.matches["1"]?.summary, "Matched in a hidden field")
        let calls = await repository.calls
        XCTAssertEqual(calls.first?.includeConcealed, true)
        XCTAssertEqual(calls.first?.query.filters.count, 1)
    }
}
