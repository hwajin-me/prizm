import Foundation

// MARK: - ItemTags

/// Tags on a vault item. Bitwarden has no tags, so a tag list is stored as the value of a text
/// custom field named "Tags" (any letter case), comma separated: the format the importer writes
/// for tags from 1Password and other sources (`CredentialImportApplier`). Other Bitwarden
/// clients show the field as an ordinary custom field, so nothing is lost there.
///
/// A "/" nests a tag under another ("Work/Clients"), as in 1Password.
nonisolated enum ItemTags {
    static let fieldName = "Tags"
    static let separator: Character = ","
    static let pathSeparator: Character = "/"

    /// The item's tags in stored order: trimmed, nested parts trimmed, empty ones dropped,
    /// duplicates (ignoring letter case) removed. Hidden fields named "Tags" are not tags.
    static func tags(of item: VaultItem) -> [String] {
        tags(in: item.metadataFields)
    }

    static func tags(in fields: [CustomField]) -> [String] {
        normalized(fields.filter(isTagField).flatMap { ($0.value ?? "").split(separator: separator).map(String.init) })
    }

    /// `fields` with the tag field set to `tags`. Other fields keep their values and order;
    /// the tag field keeps its place (extra "Tags" fields are merged into it) and is removed
    /// when no tag is left.
    static func setting(_ tags: [String], in fields: [CustomField]) -> [CustomField] {
        let tags = normalized(tags)
        let value = tags.joined(separator: "\(separator) ")
        var result: [CustomField] = []
        var placed = false
        for field in fields {
            guard isTagField(field) else { result.append(field); continue }
            guard !placed, !tags.isEmpty else { continue }
            placed = true
            // Keeps the stored spelling of the name, so other clients see no rename.
            result.append(CustomField(name: field.name, value: value, type: .text, linkedId: nil))
        }
        if !placed, !tags.isEmpty {
            result.append(CustomField(name: fieldName, value: value, type: .text, linkedId: nil))
        }
        return result
    }

    /// True when the item has `path` or a tag nested under it ("Work" covers "Work/Clients").
    static func item(_ item: VaultItem, hasTag path: String) -> Bool {
        let wanted = path.lowercased()
        return tags(of: item).contains { tag in
            let tag = tag.lowercased()
            return tag == wanted || tag.hasPrefix(wanted + String(pathSeparator))
        }
    }

    static func isTagField(_ field: CustomField) -> Bool {
        field.type == .text && field.name.trimmingCharacters(in: .whitespaces).caseInsensitiveCompare(fieldName) == .orderedSame
    }

    /// "Work / Clients " becomes "Work/Clients"; "a,,b" and "/" parts are dropped.
    static func normalized(_ tags: [String]) -> [String] {
        var seen: Set<String> = []
        var result: [String] = []
        for tag in tags {
            let path = tag.split(separator: pathSeparator)
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
                .joined(separator: String(pathSeparator))
            guard !path.isEmpty, seen.insert(path.lowercased()).inserted else { continue }
            result.append(path)
        }
        return result
    }
}

// MARK: - Tag tree

/// One tag in the sidebar tree. `count` is the number of items with this tag or a tag nested
/// under it, each item counted once.
nonisolated struct ItemTagNode: Identifiable, Equatable, Sendable {
    /// The last part of the path ("Clients").
    let name: String
    /// The full path ("Work/Clients"); what `SidebarSelection.tag` holds.
    let path: String
    let count: Int
    let children: [ItemTagNode]

    var id: String { path.lowercased() }

    /// Paths of this node and every node below it.
    var allPaths: [String] { [path] + children.flatMap(\.allPaths) }
}

nonisolated extension ItemTags {
    /// The tag tree of `items`, sorted by name at every level. Trashed items are left out, like
    /// the other sidebar counts. Tags that differ only in letter case share one node, spelled
    /// as first met. A parent exists even when no item carries it alone ("Work" for
    /// "Work/Clients").
    static func tree(of items: [VaultItem]) -> [ItemTagNode] {
        let root = TagTreeBuilder(name: "", path: "")
        for item in items where !item.isDeleted {
            for tag in tags(of: item) {
                var parent = root
                var path = ""
                for part in tag.split(separator: pathSeparator).map(String.init) {
                    path = path.isEmpty ? part : path + String(pathSeparator) + part
                    let key = part.lowercased()
                    let child = parent.children[key] ?? TagTreeBuilder(name: part, path: path)
                    parent.children[key] = child
                    child.itemIDs.insert(item.id)
                    parent = child
                    // Keeps the first spelling of the parent for the rest of the path.
                    path = child.path
                }
            }
        }
        return sorted(root.children.values.map { $0.node() })
    }

    fileprivate static func sorted(_ nodes: [ItemTagNode]) -> [ItemTagNode] {
        nodes.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }
}

/// Mutable node used only while `ItemTags.tree(of:)` runs.
private nonisolated final class TagTreeBuilder {
    let name: String
    let path: String
    var itemIDs: Set<String> = []
    var children: [String: TagTreeBuilder] = [:]
    init(name: String, path: String) { self.name = name; self.path = path }

    func node() -> ItemTagNode {
        ItemTagNode(name: name, path: path, count: itemIDs.count,
                    children: ItemTags.sorted(children.values.map { $0.node() }))
    }
}
