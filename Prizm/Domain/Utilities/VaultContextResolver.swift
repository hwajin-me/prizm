import Foundation

/// Picks the vault context for a page. Pure: no storage, no isolation.
///
/// Precedence: the window's explicit choice → the most specific matching site rule → the
/// default context → none. Specificity: an exact host rule beats every wildcard; among
/// wildcards the longer domain wins (`*.eng.company.com` over `*.company.com`); equal ones
/// keep the order the user listed them in.
nonisolated struct VaultContextResolver: Sendable {
    let configuration: VaultContextConfiguration
    var suffixes: PublicSuffixList = .shared

    /// `host` may also be a URL or a service string (`https://company.com/login`).
    func context(forHost host: String?, windowChoice: VaultContextChoice = .automatic) -> VaultContext? {
        switch windowChoice {
        case .noContext:
            return nil
        case .context(let id):
            // A context deleted since the window chose it falls back to the automatic choice.
            if let context = configuration.context(id: id) { return context }
        case .automatic:
            break
        }
        if let host = host.flatMap(Self.canonicalHost), let rule = matchingRule(forCanonicalHost: host),
           let context = configuration.context(id: rule.contextID) {
            return context
        }
        return configuration.defaultContextID.flatMap(configuration.context(id:))
    }

    /// The rule that decides `host`, if any (for Settings' "Test a site" and the Safari switch).
    func matchingRule(forHost host: String) -> VaultContextRule? {
        Self.canonicalHost(host).flatMap(matchingRule(forCanonicalHost:))
    }

    private func matchingRule(forCanonicalHost host: String) -> VaultContextRule? {
        var best: (rule: VaultContextRule, score: Int)?
        for rule in configuration.rules {
            guard let score = specificity(of: rule, forHost: host) else { continue }
            if score > (best?.score ?? -1) { best = (rule, score) }
        }
        return best?.rule
    }

    /// Nil when `rule` does not cover `host`; otherwise higher is more specific.
    private func specificity(of rule: VaultContextRule, forHost host: String) -> Int? {
        switch rule.parsed {
        case .host(let pattern)?:
            return pattern == host ? Int.max : nil
        case .domainSuffix(let domain)?:
            guard host == domain || host.hasSuffix("." + domain) else { return nil }
            // Public-suffix guard at match time too: a rule written by another process (or before
            // a list update) for `*.co.uk` must not claim every British site. Single labels
            // (`*.com`) are refused without the list.
            guard domain.contains("."), suffixes.publicSuffix(for: domain) != domain else { return nil }
            return domain.split(separator: ".").count
        case nil:
            return nil
        }
    }

    /// Lower-case Unicode host of a host, URL or service string; nil when there is none.
    static func canonicalHost(_ value: String) -> String? {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        let host: String
        if trimmed.contains("://") {
            guard let parsed = URL(string: trimmed)?.host, !parsed.isEmpty else { return nil }
            host = parsed
        } else {
            host = String(trimmed.split(separator: "/", maxSplits: 1).first ?? "")
        }
        return PublicSuffixList.canonicalHost(host)
    }
}

/// Puts the active context's logins first, or shows only them when the context says so.
/// With no context, or no account to compare with, the order is returned unchanged.
nonisolated enum VaultContextRanking {
    /// Stable: the caller's order (`LoginMatchRanking`) is kept inside each group.
    static func ordered<Value>(_ values: [Value], context: VaultContext?, accountID: String?,
                               item: (Value) -> VaultItem) -> [Value] {
        guard let context, let accountID, !context.sources.isEmpty else { return values }
        var inside: [Value] = []
        var outside: [Value] = []
        for value in values {
            if context.contains(item(value), accountID: accountID) { inside.append(value) } else { outside.append(value) }
        }
        return context.onlyThisContext ? inside : inside + outside
    }

    static func ranking(_ ranked: [LoginMatchRanking.Ranked], context: VaultContext?,
                        accountID: String?) -> [LoginMatchRanking.Ranked] {
        ordered(ranked, context: context, accountID: accountID) { $0.item }
    }

    static func ranking(_ items: [VaultItem], context: VaultContext?, accountID: String?) -> [VaultItem] {
        ordered(items, context: context, accountID: accountID) { $0 }
    }
}
