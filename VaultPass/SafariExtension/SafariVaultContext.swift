import Foundation

/// Which vault context (work, personal, …) applies to a Safari page, and why: the window's
/// own choice, a site rule, or the default (`VaultContextResolver` gives the precedence).
/// The popover shows the reason in its header, e.g. "Work · company.com rule".
nonisolated struct SafariContextResolution: Equatable, Sendable {
    enum Reason: Equatable, Sendable {
        /// Chosen in this window's switcher (a context, or "No Context").
        case window
        /// The site rule with this pattern.
        case rule(String)
        case defaultContext
        /// Contexts exist, but no rule matches and there is no default.
        case none
        /// No contexts are set up: Safari looks and orders exactly as without the feature.
        case notConfigured
    }

    let context: VaultContext?
    let reason: Reason

    /// `host` is the page's host (or origin). Empty configuration: no context, nothing shown.
    static func resolve(_ configuration: VaultContextConfiguration, choice: VaultContextChoice, host: String?,
                        suffixes: PublicSuffixList = .shared) -> SafariContextResolution {
        guard !configuration.isEmpty else { return SafariContextResolution(context: nil, reason: .notConfigured) }
        switch choice {
        case .noContext:
            return SafariContextResolution(context: nil, reason: .window)
        case .context(let id):
            // A context deleted since the window chose it falls back to the site rules.
            if let context = configuration.context(id: id) { return SafariContextResolution(context: context, reason: .window) }
        case .automatic:
            break
        }
        let resolver = VaultContextResolver(configuration: configuration, suffixes: suffixes)
        if let host, let rule = resolver.matchingRule(forHost: host), let context = configuration.context(id: rule.contextID) {
            return SafariContextResolution(context: context, reason: .rule(rule.pattern))
        }
        if let context = configuration.defaultContextID.flatMap(configuration.context(id:)) {
            return SafariContextResolution(context: context, reason: .defaultContext)
        }
        return SafariContextResolution(context: nil, reason: .none)
    }

    /// "Work · company.com rule"; nil when no contexts are set up.
    var hint: String? {
        let name = context?.name ?? "No context"
        switch reason {
        case .window: return "\(name) · chosen for this window"
        case .rule(let pattern): return "\(name) · \(pattern) rule"
        case .defaultContext: return "\(name) · default"
        case .none: return "\(name) · no rule for this site"
        case .notConfigured: return nil
        }
    }
}

/// Each Safari window's context choice, for as long as the window is open. Kept in the
/// extension's memory only (`VaultContextWindowChoices`); a window Safari no longer lists
/// loses its choice the next time VaultPass looks (`keepOnly`), since Safari does not tell an
/// extension that a window closed.
@MainActor
final class SafariWindowContexts {
    static let shared = SafariWindowContexts()

    private let choices: VaultContextWindowChoices
    /// Windows with a choice, to forget them once they are gone.
    private var windows: Set<SafariWindowID> = []

    init(choices: VaultContextWindowChoices = .shared) {
        self.choices = choices
    }

    func choice(for window: SafariWindowID?) -> VaultContextChoice {
        guard let window, windows.contains(window) else { return .automatic }
        return choices.choice(forWindow: Self.key(window))
    }

    func set(_ choice: VaultContextChoice, for window: SafariWindowID) {
        choices.setChoice(choice, forWindow: Self.key(window))
        if choice == .automatic { windows.remove(window) } else { windows.insert(window) }
    }

    /// Forgets the choice of every window not in `open` (closed since).
    func keepOnly(_ open: [SafariWindowID]) {
        let open = Set(open)
        for window in windows where !open.contains(window) {
            choices.removeWindow(Self.key(window))
        }
        windows.formIntersection(open)
    }

    private static func key(_ window: SafariWindowID) -> String { "safari-window-\(window.rawValue)" }
}

/// App side: the context a Safari listing named (`SafariFillRequest.context`), resolved against
/// the saved configuration and the unlocked account. Only reorders or narrows the rows the
/// usual matching produced; it can never add one, so a forged ID changes nothing that matters.
nonisolated struct SafariContextOrder: Sendable {
    let context: VaultContext
    let accountID: String

    /// Nil, leaving the order unchanged, without an ID, a known context or an account.
    static func make(contextID: String?, configuration: VaultContextConfiguration, accountID: String?) -> SafariContextOrder? {
        guard let contextID, let accountID, let context = configuration.context(id: contextID) else { return nil }
        return SafariContextOrder(context: context, accountID: accountID)
    }

    func apply(_ ranked: [LoginMatchRanking.Ranked]) -> [LoginMatchRanking.Ranked] {
        VaultContextRanking.ranking(ranked, context: context, accountID: accountID)
    }
}

/// App side: the saved vault contexts and the unlocked account, read for one Safari request.
/// Listings order (or narrow) by the context the window names; fills and row actions check
/// their grant against it again (`SafariFillSession`), so a login hidden by an "only this
/// context" choice made after the listing cannot be filled with the listing's grant.
nonisolated struct SafariContextState: Sendable {
    let configuration: VaultContextConfiguration
    let accountID: String?
    /// Changes whenever the contexts, their sources or the rules change. In-memory only.
    let revision: Int

    init(configuration: VaultContextConfiguration, accountID: String?) {
        self.configuration = configuration
        self.accountID = accountID
        revision = Self.revision(of: configuration)
    }

    func order(for contextID: String?) -> SafariContextOrder? {
        SafariContextOrder.make(contextID: contextID, configuration: configuration, accountID: accountID)
    }

    /// Whether `item` may be listed or filled under `contextID` now: always, unless that
    /// context lists only its own logins and `item` is not one of them.
    func allows(_ item: VaultItem, contextID: String?) -> Bool {
        guard let order = order(for: contextID), order.context.onlyThisContext else { return true }
        return order.context.contains(item, accountID: order.accountID)
    }

    static func revision(of configuration: VaultContextConfiguration) -> Int {
        var hasher = Hasher()
        hasher.combine(configuration.contexts)
        hasher.combine(configuration.rules)
        hasher.combine(configuration.defaultContextID)
        return hasher.finalize()
    }
}
