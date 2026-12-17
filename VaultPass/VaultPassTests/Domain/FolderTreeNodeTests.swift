import XCTest
@testable import VaultPass

final class FolderTreeNodeTests: XCTestCase {
    private func ids(_ nodes: [FolderTreeNode]) -> Set<String> {
        Set(nodes.flatMap { [$0.id] + ids($0.children) })
    }

    func testDuplicateNamesKeepBothFolders() {
        let tree = FolderTreeNode.buildTree(from: [Folder(id: "a", name: "Work"), Folder(id: "b", name: "work")])
        XCTAssertEqual(ids(tree), ["a", "b"], "Neither folder may disappear from the sidebar")
    }

    func testDuplicateNameWithChildrenKeepsEveryFolder() {
        let tree = FolderTreeNode.buildTree(from: [Folder(id: "a", name: "Work"), Folder(id: "c", name: "Work/Sub"),
                                                   Folder(id: "b", name: "Work")])
        XCTAssertEqual(ids(tree), ["a", "b", "c"])
    }

    func testVirtualParentIsPromotedToTheRealFolder() {
        let tree = FolderTreeNode.buildTree(from: [Folder(id: "c", name: "Work/Sub"), Folder(id: "a", name: "Work")])
        XCTAssertEqual(tree.count, 1)
        XCTAssertEqual(tree.first?.id, "a")
        XCTAssertEqual(tree.first?.children.map(\.id), ["c"])
    }
}
