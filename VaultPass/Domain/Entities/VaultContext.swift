import Foundation

/// Where a vault item comes from, as a vault context names it. IDs only: the local account ID
/// (`AccountRegistry`), and an organization ID within that account.
nonisolated enum VaultSource: Codable, Equatable, Hashable, Sendable {
    /// Every item of the account: its personal vault and all its organizations.
    case account(id: String)
    /// Items shared through one organization of the account.
    case organization(accountID: String, organizationID: String)
    /// The account's own items, not shared through an organization.
    case personalVault(accountID: String)

    var accountID: String {
        switch self {
        case .account(let id): id
        case .organization(let accountID, _), .personalVault(let accountID): accountID
        }
    }

    /// Whether `item`, decrypted from `accountID`'s vault, comes from this source.
    func contains(_ item: VaultItem, accountID current: String) -> Bool {
        switch self {
        case .account(let id): id == current
        case .personalVault(let id): id == current && item.organizationId == nil
        case .organization(let id, let organizationID): id == current && item.organizationId == organizationID
        }
    }
}

/// A named group of vault sources ("Work", "Personal") whose logins Safari, the AutoFill
/// picker and Quick Access offer first while the context is active.
///
/// Why: a Safari App Extension cannot see which Safari profile a window belongs to, so the
/// context comes from site rules, a per-window choice or a default (`VaultContextResolver`).
nonisolated struct VaultContext: Codable, Equatable, Hashable, Identifiable, Sendable {
    var id: String = UUID().uuidString
    var name: String
    /// SF Symbol shown next to the name.
    var symbol: String = "briefcase"
    var sources: [VaultSource] = []
    /// Hide logins from other sources instead of listing them after this context's. Off by default.
    var onlyThisContext = false

    func contains(_ item: VaultItem, accountID: String) -> Bool {
        sources.contains { $0.contains(item, accountID: accountID) }
    }

    static let maximumNameLength = 64
    /// Symbols offered in Settings.
    static let symbols = ["briefcase", "house", "person", "building.2", "graduationcap", "heart", "star", "folder"]
}

/// "company.com → Work": a site pattern and the context it selects.
nonisolated struct VaultContextRule: Codable, Equatable, Hashable, Identifiable, Sendable {
    var id: String = UUID().uuidString
    /// `company.com` (that host only) or `*.company.com` (the domain and every subdomain).
    var pattern: String
    var contextID: String

    nonisolated enum Pattern: Equatable, Sendable {
        case host(String)
        case domainSuffix(String)
    }

    /// The parsed pattern in canonical (lower-case Unicode) form, or nil if it is not a host.
    /// A pasted URL is reduced to its host, as users copy them from the address bar.
    var parsed: Pattern? { Self.parse(pattern) }

    static func parse(_ raw: String) -> Pattern? {
        var text = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if text.contains("://") {
            guard let host = URL(string: text)?.host else { return nil }
            text = host
        }
        let wildcard = text.hasPrefix("*.")
        if wildcard { text.removeFirst(2) }
        guard !text.isEmpty, !text.contains(where: { "*/?#@ :".contains($0) }),
              let canonical = PublicSuffixList.canonicalHost(text) else { return nil }
        return wildcard ? .domainSuffix(canonical) : .host(canonical)
    }
}

/// How a Safari window chose its context: by rules and default, a named context, or none.
nonisolated enum VaultContextChoice: Codable, Equatable, Hashable, Sendable {
    case automatic
    case context(id: String)
    /// Plain ranking in this window, whatever the rules say.
    case noContext
}

/// Everything the user configured: contexts, site rules (in their order) and the default.
nonisolated struct VaultContextConfiguration: Codable, Equatable, Sendable {
    var contexts: [VaultContext] = []
    var rules: [VaultContextRule] = []
    /// Used when no window choice and no rule applies; nil means no context then.
    var defaultContextID: String?

    static let maximumContexts = 32
    static let maximumRules = 500

    var isEmpty: Bool { contexts.isEmpty }

    func context(id: String) -> VaultContext? { contexts.first { $0.id == id } }

    /// Checks what Settings saves. Rules for a wildcard over a public suffix (`*.com`,
    /// `*.co.uk`) are refused: they would claim every site of a country or registry.
    func validate(suffixes: PublicSuffixList = .shared) throws {
        guard contexts.count <= Self.maximumContexts, rules.count <= Self.maximumRules else {
            throw VaultContextError.tooMany
        }
        var names: Set<String> = []
        for context in contexts {
            let name = context.name.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !name.isEmpty, name.count <= VaultContext.maximumNameLength else { throw VaultContextError.invalidName }
            guard names.insert(name.lowercased()).inserted else { throw VaultContextError.duplicateName(name) }
        }
        let ids = Set(contexts.map(\.id))
        if let defaultContextID, !ids.contains(defaultContextID) { throw VaultContextError.unknownContext }
        for rule in rules {
            guard ids.contains(rule.contextID) else { throw VaultContextError.unknownContext }
            switch rule.parsed {
            case nil:
                throw VaultContextError.invalidPattern(rule.pattern)
            case .domainSuffix(let domain)?:
                // Needs the list: without it nothing proves the domain is not a public suffix.
                guard suffixes.registrableDomain(for: domain) != nil else {
                    throw VaultContextError.publicSuffixPattern(rule.pattern)
                }
            case .host?:
                break
            }
        }
    }

    /// What another process may have written, reduced to what is usable: unknown references
    /// and unreadable patterns are dropped rather than failing every lookup.
    func sanitized() -> VaultContextConfiguration {
        var copy = self
        copy.contexts = Array(contexts.prefix(Self.maximumContexts))
        let ids = Set(copy.contexts.map(\.id))
        copy.rules = Array(rules.filter { ids.contains($0.contextID) && $0.parsed != nil }.prefix(Self.maximumRules))
        if let id = defaultContextID, !ids.contains(id) { copy.defaultContextID = nil }
        return copy
    }
}

nonisolated enum VaultContextError: Error, LocalizedError, Equatable {
    case invalidName
    case duplicateName(String)
    case invalidPattern(String)
    case publicSuffixPattern(String)
    case unknownContext
    case tooMany
    case tooLarge
    case storeUnavailable

    var errorDescription: String? {
        switch self {
        case .invalidName: "Give the context a name of up to \(VaultContext.maximumNameLength) characters."
        case .duplicateName(let name): "There is already a context named “\(name)”."
        case .invalidPattern(let pattern): "“\(pattern)” is not a website. Enter a host such as company.com or *.company.com."
        case .publicSuffixPattern(let pattern): "“\(pattern)” covers a whole public domain. Use a site's own domain, such as *.company.com."
        case .unknownContext: "The rule points to a context that no longer exists."
        case .tooMany: "Too many contexts or site rules."
        case .tooLarge: "The vault contexts are too large to save."
        case .storeUnavailable: "Vault contexts could not be saved: the shared app storage is unavailable."
        }
    }
}
