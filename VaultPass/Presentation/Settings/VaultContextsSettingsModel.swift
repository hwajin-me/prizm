import Foundation
import Observation
import os.log

/// Settings › Vault Contexts: work/personal groups of vault sources and the site rules that
/// pick one. Every change is validated and saved at once to the App Group
/// (`VaultContextStore`), where Safari and AutoFill read it; a refused change keeps the
/// saved state and says why.
@MainActor
@Observable
final class VaultContextsSettingsModel {
    private(set) var configuration = VaultContextConfiguration()
    /// Organizations of the active account; empty while its vault is locked.
    private(set) var organizations: [Organization] = []
    var errorMessage: String?

    @ObservationIgnored private let store: VaultContextStore
    @ObservationIgnored private let suffixes: PublicSuffixList
    @ObservationIgnored private let loadOrganizations: () async throws -> [Organization]
    @ObservationIgnored private let logger = Logger(subsystem: "com.vaultpass", category: "VaultContexts")

    init(store: VaultContextStore = VaultContextStore(), suffixes: PublicSuffixList = .shared,
         organizations: @escaping () async throws -> [Organization]) {
        self.store = store
        self.suffixes = suffixes
        self.loadOrganizations = organizations
    }

    func reload() async {
        do {
            configuration = try store.load()
        } catch {
            logger.error("Vault contexts unreadable: \(error.localizedDescription, privacy: .public)")
            errorMessage = "Saved vault contexts could not be read. Saving here replaces them."
        }
        do {
            organizations = try await loadOrganizations()
        } catch {
            // A locked vault has no organizations to show; the sources already chosen stay.
            logger.info("Organizations unavailable for Vault Contexts: \(error.localizedDescription, privacy: .public)")
            organizations = []
        }
    }

    // MARK: - Contexts

    /// Adds "Work", then "Personal", then "Context 3"… and returns its ID.
    @discardableResult
    func addContext() -> String? {
        let taken = Set(configuration.contexts.map { $0.name.lowercased() })
        let name = ["Work", "Personal"].first { !taken.contains($0.lowercased()) }
            ?? ((configuration.contexts.count + 1)...).lazy.map { "Context \($0)" }.first { !taken.contains($0.lowercased()) }!
        let context = VaultContext(name: name, symbol: name == "Personal" ? "house" : "briefcase")
        return apply { $0.contexts.append(context) } ? context.id : nil
    }

    func rename(_ id: String, to name: String) {
        apply { update(&$0, id) { $0.name = name.trimmingCharacters(in: .whitespacesAndNewlines) } }
    }

    func setSymbol(_ symbol: String, for id: String) {
        apply { update(&$0, id) { $0.symbol = symbol } }
    }

    func setOnlyThisContext(_ only: Bool, for id: String) {
        apply { update(&$0, id) { $0.onlyThisContext = only } }
    }

    func setSource(_ source: VaultSource, included: Bool, in id: String) {
        apply {
            update(&$0, id) { context in
                context.sources.removeAll { $0 == source }
                if included { context.sources.append(source) }
            }
        }
    }

    /// Also removes its site rules and, if it was the default, the default.
    func deleteContext(_ id: String) {
        apply { configuration in
            configuration.contexts.removeAll { $0.id == id }
            configuration.rules.removeAll { $0.contextID == id }
            if configuration.defaultContextID == id { configuration.defaultContextID = nil }
        }
    }

    func setDefault(_ id: String?) {
        apply { $0.defaultContextID = id }
    }

    // MARK: - Site rules

    /// "company.com → Work". Returns false (with `errorMessage`) when the pattern is refused.
    @discardableResult
    func addRule(pattern: String, contextID: String) -> Bool {
        let trimmed = pattern.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return false }
        return apply { $0.rules.append(VaultContextRule(pattern: trimmed, contextID: contextID)) }
    }

    func setContext(_ contextID: String, forRule id: String) {
        apply { configuration in
            guard let index = configuration.rules.firstIndex(where: { $0.id == id }) else { return }
            configuration.rules[index].contextID = contextID
        }
    }

    func removeRule(_ id: String) {
        apply { $0.rules.removeAll { $0.id == id } }
    }

    /// Which context a site gets with no window choice, for "Test a Site".
    func contextName(forSite site: String) -> String {
        let resolver = VaultContextResolver(configuration: configuration, suffixes: suffixes)
        return resolver.context(forHost: site)?.name ?? "No context"
    }

    func context(_ id: String) -> VaultContext? { configuration.context(id: id) }

    // MARK: - Saving

    @discardableResult
    private func apply(_ change: (inout VaultContextConfiguration) -> Void) -> Bool {
        var next = configuration
        change(&next)
        guard next != configuration else { return true }
        do {
            try store.save(next, suffixes: suffixes)
            configuration = next
            errorMessage = nil
            return true
        } catch {
            logger.error("Vault contexts not saved: \(error.localizedDescription, privacy: .public)")
            errorMessage = error.localizedDescription
            return false
        }
    }

    private func update(_ configuration: inout VaultContextConfiguration, _ id: String,
                        _ change: (inout VaultContext) -> Void) {
        guard let index = configuration.contexts.firstIndex(where: { $0.id == id }) else { return }
        change(&configuration.contexts[index])
    }
}
