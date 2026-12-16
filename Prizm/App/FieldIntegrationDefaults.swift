import Foundation

// App-only overloads of Domain helpers that read the field-integration settings in force
// (`FieldIntegrations`). The Domain versions take the configuration as a parameter.

nonisolated extension ItemFieldDiff {
    static func deltas(from old: VaultItem, to new: VaultItem) -> [Delta] {
        deltas(from: old, to: new, configuration: FieldIntegrations.current)
    }
}

nonisolated extension SecurityCheckAnalyzer {
    /// Reads the configuration once for the whole pass (it sits behind a lock).
    static func analyze(_ items: [VaultItem], collections: [OrgCollection], now: Date) throws -> SecurityReport {
        try analyze(items, collections: collections, now: now, configuration: FieldIntegrations.current)
    }

    static func documentExpiryDay(_ item: VaultItem, calendar: Calendar) -> Date? {
        documentExpiryDay(item, calendar: calendar, configuration: FieldIntegrations.current)
    }
}

nonisolated extension ItemDuplicate {
    static func draft(from item: VaultItem) -> DraftVaultItem {
        draft(from: item, configuration: FieldIntegrations.current)
    }
}

nonisolated extension VaultSearchIndex {
    /// Reads the settings and their revision once for the whole pass.
    @discardableResult
    mutating func rebuild(items: [VaultItem], folders: [Folder], collections: [OrgCollection],
                          organizations: [Organization]) -> Int {
        rebuild(items: items, folders: folders, collections: collections, organizations: organizations,
                configuration: FieldIntegrations.current, integrationsRevision: FieldIntegrations.revision)
    }

    @discardableResult
    mutating func update(_ item: VaultItem) -> Bool {
        update(item, configuration: FieldIntegrations.current, integrationsRevision: FieldIntegrations.revision)
    }
}
