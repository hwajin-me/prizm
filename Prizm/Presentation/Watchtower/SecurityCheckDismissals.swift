import Foundation

/// Items and categories the user chose to ignore in Security Check.
///
/// Stored in `AppDefaults.store` (never `UserDefaults.standard` directly, so tests stay
/// isolated). Only non-secret identifiers are written: "<category>:<item ID>" strings and
/// category raw values. No names, URLs, passwords or findings are persisted.
nonisolated struct SecurityCheckDismissals: Equatable {
    static let itemsKey = "securityCheck.ignoredItems"
    static let categoriesKey = "securityCheck.ignoredCategories"

    private(set) var issueIDs: Set<String>
    private(set) var categories: Set<SecurityIssueKind>

    init(issueIDs: Set<String> = [], categories: Set<SecurityIssueKind> = []) {
        self.issueIDs = issueIDs
        self.categories = categories
    }

    init(defaults: UserDefaults) {
        issueIDs = Set(defaults.stringArray(forKey: Self.itemsKey) ?? [])
        categories = Set((defaults.stringArray(forKey: Self.categoriesKey) ?? []).compactMap(SecurityIssueKind.init(rawValue:)))
    }

    func save(to defaults: UserDefaults) {
        defaults.set(issueIDs.sorted(), forKey: Self.itemsKey)
        defaults.set(categories.map(\.rawValue).sorted(), forKey: Self.categoriesKey)
    }

    var isEmpty: Bool { issueIDs.isEmpty && categories.isEmpty }

    func isIgnored(_ issue: SecurityIssue) -> Bool { issueIDs.contains(issue.id) }
    func isIgnored(_ kind: SecurityIssueKind) -> Bool { categories.contains(kind) }

    mutating func ignore(_ issue: SecurityIssue) { issueIDs.insert(issue.id) }
    mutating func restore(_ issue: SecurityIssue) { issueIDs.remove(issue.id) }
    mutating func ignore(_ kind: SecurityIssueKind) { categories.insert(kind) }
    mutating func restore(_ kind: SecurityIssueKind) { categories.remove(kind) }
    mutating func restoreAll() { issueIDs.removeAll(); categories.removeAll() }
}
