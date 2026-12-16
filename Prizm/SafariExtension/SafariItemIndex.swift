import Foundation

/// The app's per-session lookup for Safari requests, built once per vault state (off the main
/// actor, inside `SafariFillSession`) instead of scanning and URI-matching every item on every
/// request. It holds no item content: positions, site keys and flags only. Items are read
/// from the vault's own array (the one the fingerprint was taken from) for each request.
///
/// Logins are keyed by the registrable domain of each web URI (the exact host when the Public
/// Suffix List has no answer). `LoginURI.match` only ever matches a web page whose host is the
/// saved host or shares its registrable domain, so the key gives a superset of the matches;
/// the full eligibility check still runs on that small set. App links, mobile-app identifiers,
/// regular expressions and "never" rules cannot match a web page and are not indexed.
nonisolated struct SafariItemIndex: Sendable {
    let fingerprint: Int
    let positions: [String: Int]
    let logins: [String: [Int]]
    let cards: [Int]
    let identities: [Int]
    /// Logins whose one-time-code seed parses; read when the index is built, never per row.
    let withCode: Set<Int>
    /// Items with a "Sign in with" link; their chains are read from the vault when listed.
    let linked: Set<String>

    init(items: [VaultItem], fingerprint: Int, suffixes: PublicSuffixList = .shared) {
        self.fingerprint = fingerprint
        var positions: [String: Int] = [:]
        var logins: [String: [Int]] = [:]
        var cards: [Int] = []
        var identities: [Int] = []
        var withCode: Set<Int> = []
        var linked: Set<String> = []
        for (index, item) in items.enumerated() where !item.isDeleted {
            if positions[item.id] == nil { positions[item.id] = index }
            switch item.content {
            case .login(let login):
                var sites: Set<String> = []
                for uri in login.uris {
                    if let host = Self.webHost(uri) { sites.insert(Self.site(host, suffixes: suffixes)) }
                }
                for site in sites { logins[site, default: []].append(index) }
                if SafariFillProjection.hasCode(login) { withCode.insert(index) }
            case .card: cards.append(index)
            case .identity: identities.append(index)
            default: break
            }
            // Most items have no custom fields: skip parsing metadata for them.
            if !item.metadataFields.isEmpty, item.itemMetadata.signInWith != nil { linked.insert(item.id) }
        }
        self.positions = positions; self.logins = logins; self.cards = cards
        self.identities = identities; self.withCode = withCode; self.linked = linked
    }

    /// Changes whenever an item is added, removed, edited, favorited or re-prompted, or the
    /// field-name settings that change projections change. Cheap: no decryption, no parsing.
    static func fingerprint(_ items: [VaultItem], settings: [String] = []) -> Int {
        var hasher = Hasher()
        hasher.combine(items.count)
        for item in items {
            hasher.combine(item.id)
            hasher.combine(item.revisionDate)
            hasher.combine(item.isFavorite)
            hasher.combine(item.isDeleted)
            hasher.combine(item.reprompt)
            hasher.combine(item.name)
        }
        hasher.combine(settings)
        return hasher.finalize()
    }

    /// The canonical host of a saved URI that can match web pages, or nil.
    static func webHost(_ uri: LoginURI) -> String? {
        guard uri.matchType != .never, uri.matchType != .regularExpression, LoginLink.classify(uri.uri) == .web,
              let parts = URLComponents(string: uri.uri.contains("://") ? uri.uri : "https://" + uri.uri),
              let raw = parts.host?.lowercased() else { return nil }
        return PublicSuffixList.canonicalHost(raw)
    }

    static func site(_ host: String, suffixes: PublicSuffixList = .shared) -> String {
        suffixes.registrableDomain(for: host) ?? host
    }

    /// Items worth the full eligibility check for this request, in vault order. `items` must
    /// be the array this index's fingerprint was taken from.
    func candidates(for request: SafariFillRequest, in items: [VaultItem], suffixes: PublicSuffixList = .shared) -> [VaultItem] {
        let positions: [Int]
        switch request.kind {
        case "login", "otp":
            guard let parts = URLComponents(string: request.origin), let raw = parts.host?.lowercased(),
                  let host = PublicSuffixList.canonicalHost(raw) else { return [] }
            let found = logins[Self.site(host, suffixes: suffixes)] ?? []
            positions = request.kind == "otp" ? found.filter(withCode.contains) : found
        case "card": positions = cards
        default: positions = identities
        }
        return positions.compactMap { $0 < items.count ? items[$0] : nil }
    }

    func item(_ id: String?, in items: [VaultItem]) -> VaultItem? {
        guard let id, let position = positions[id], position < items.count, items[position].id == id else { return nil }
        return items[position]
    }
}
