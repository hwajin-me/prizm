import Foundation

// MARK: - Results

/// A category of finding. Raw values are persisted (ignored categories and items), so they
/// must never change.
nonisolated enum SecurityIssueKind: String, CaseIterable, Sendable {
    case breached
    case reused
    case weak
    case insecureWebsite
    case expired
    case expiringSoon
    /// Information only: an old password is not a problem by itself.
    case unchangedPassword

    var isInformational: Bool { self == .unchangedPassword }
}

/// One finding about one item. Holds the item ID, the category and non-secret detail only;
/// never a password, hash or URL.
nonisolated struct SecurityIssue: Identifiable, Equatable, Hashable, Sendable {
    nonisolated enum Detail: Equatable, Hashable, Sendable {
        case none
        /// `group` numbers the set of items that share one password (stable within a report).
        case reused(group: Int, size: Int)
        case insecureWebsites(count: Int)
        /// Last valid moment's day (or month, for cards), as a UTC calendar date.
        case expiry(Date, monthOnly: Bool)
        case lastEdited(Date)
    }

    let itemID: String
    let kind: SecurityIssueKind
    let detail: Detail

    /// Also the persisted key of an ignored item: "<kind>:<item ID>".
    var id: String { kind.rawValue + ":" + itemID }
}

/// What the screen needs to show a row, without any secret.
nonisolated struct SecurityItemSummary: Equatable, Sendable {
    let id: String
    let name: String
    let type: ItemType
    let revisionDate: Date
}

nonisolated struct SecurityReport: Equatable, Sendable {
    let issues: [SecurityIssue]
    /// Every active (not trashed) item, keyed by ID, for row display and later breach results.
    let items: [String: SecurityItemSummary]
    /// Logins whose password was examined.
    let passwordCount: Int
    let generatedAt: Date

    static func empty(at date: Date) -> SecurityReport {
        SecurityReport(issues: [], items: [:], passwordCount: 0, generatedAt: date)
    }
}

/// Passwords eligible for the online breach check. Exists only inside one check.
nonisolated struct BreachCandidateSet: Sendable {
    let candidates: [BreachCandidate]
    /// Revision of each candidate's item at extraction, so a later result can be dropped once
    /// the item has been edited.
    let revisions: [String: Date]
    /// Logins left out because they require master password re-prompt.
    let skippedProtectedCount: Int
}

// MARK: - Analyzer

/// The on-device part of Security Check. Pure and synchronous; callers run it off the main
/// actor. One pass over the items, then one pass over the distinct passwords.
///
/// Scope decisions:
/// - Trashed items are ignored.
/// - Password checks (reused, weak, unchanged) skip organization items whose password the user
///   may not view: reporting "reused" across a hidden password would reveal it.
/// - Re-prompt items are analysed locally (nothing is revealed: results are IDs only), but are
///   excluded from the online breach check, see `breachCandidates(in:collections:)`.
/// - "Missing one-time code" is not checked: knowing which sites support one is only possible
///   with a third-party site list, and none is bundled.
nonisolated enum SecurityCheckAnalyzer {

    enum Policy {
        /// Cards, licences and other documents count as "expiring soon" this many months ahead.
        static let expiringSoonMonths = 3
        /// Passports get longer notice: many countries require six months of validity on entry.
        /// Matches `ItemTemplate.expiresSoon`.
        static let passportExpiringSoonMonths = 6
        /// Logins not edited for this long are listed for information only.
        static let unchangedPasswordYears = 3
        /// How often the loop checks for cancellation.
        static let cancellationStride = 256
    }

    /// Custom text field names (compared case-insensitively) whose ISO `yyyy-MM-dd` value is
    /// read as an expiry date. This is how memberships and other documents without a native
    /// expiry field are covered.
    static let expiryFieldNames: Set<String> = [
        "expiry", "expires", "expiry date", "expires on", "expiration", "expiration date",
        "valid until", "valid thru", "valid through",
    ]

    static func analyze(_ items: [VaultItem], collections: [OrgCollection], now: Date,
                        configuration: FieldIntegrationSettings) throws -> SecurityReport {
        let calendar = ItemTemplate.dateCalendar
        let unchangedCutoff = calendar.date(byAdding: .year, value: -Policy.unchangedPasswordYears, to: now) ?? now
        let soonLimit = calendar.date(byAdding: .month, value: Policy.expiringSoonMonths, to: now) ?? now
        let passportSoonLimit = calendar.date(byAdding: .month, value: Policy.passportExpiringSoonMonths, to: now) ?? now

        var issues: [SecurityIssue] = []
        var summaries: [String: SecurityItemSummary] = [:]
        summaries.reserveCapacity(items.count)
        // Local to this call and released on return; results never contain a password.
        // Keyed by bytes: Swift strings treat composed and decomposed accents as equal, but they
        // are different passwords to a website.
        var itemsByPassword: [Data: [String]] = [:]
        var passwordOrder: [String] = []
        var passwordCount = 0

        for (index, item) in items.enumerated() {
            if index % Policy.cancellationStride == 0 { try Task.checkCancellation() }
            // Watchtower checks what is in use: archived items are left out, as in 1Password.
            guard item.isInActiveVault else { continue }
            summaries[item.id] = SecurityItemSummary(id: item.id, name: item.name, type: itemType(of: item),
                                                     revisionDate: item.revisionDate)

            var expiry: (end: Date, shown: Date, monthOnly: Bool, soonLimit: Date)?
            switch item.content {
            case .login(let login):
                if let password = login.password, item.canViewPassword(in: collections) {
                    passwordCount += 1
                    let key = Data(password.utf8)
                    if itemsByPassword[key] == nil { passwordOrder.append(password) }
                    itemsByPassword[key, default: []].append(item.id)
                    if item.revisionDate < unchangedCutoff {
                        issues.append(SecurityIssue(itemID: item.id, kind: .unchangedPassword,
                                                    detail: .lastEdited(item.revisionDate)))
                    }
                }
                let insecure = login.uris.reduce(0) { $0 + (isInsecureWebsite($1.uri) ? 1 : 0) }
                if insecure > 0 {
                    issues.append(SecurityIssue(itemID: item.id, kind: .insecureWebsite,
                                                detail: .insecureWebsites(count: insecure)))
                }
            case .card(let card):
                if let month = cardExpiryMonth(card, calendar: calendar),
                   let end = calendar.date(byAdding: .month, value: 1, to: month) {
                    expiry = (end: end, shown: month, monthOnly: true, soonLimit: soonLimit)
                }
            case .identity, .secureNote, .sshKey:
                break
            }
            if expiry == nil, let day = documentExpiryDay(item, calendar: calendar, configuration: configuration),
               let end = calendar.date(byAdding: .day, value: 1, to: day) {
                expiry = (end: end, shown: day, monthOnly: false,
                          soonLimit: item.template(configuration: configuration) == .passport ? passportSoonLimit : soonLimit)
            }
            if let expiry {
                if now >= expiry.end {
                    issues.append(SecurityIssue(itemID: item.id, kind: .expired,
                                                detail: .expiry(expiry.shown, monthOnly: expiry.monthOnly)))
                } else if expiry.end <= expiry.soonLimit {
                    issues.append(SecurityIssue(itemID: item.id, kind: .expiringSoon,
                                                detail: .expiry(expiry.shown, monthOnly: expiry.monthOnly)))
                }
            }
        }

        // One estimate per distinct password; groups numbered in order of first appearance.
        var group = 0
        for (index, password) in passwordOrder.enumerated() {
            if index % Policy.cancellationStride == 0 { try Task.checkCancellation() }
            guard let ids = itemsByPassword[Data(password.utf8)] else { continue }
            if PasswordStrengthEstimator.isWeak(password) {
                issues += ids.map { SecurityIssue(itemID: $0, kind: .weak, detail: .none) }
            }
            if ids.count > 1 {
                group += 1
                issues += ids.map { SecurityIssue(itemID: $0, kind: .reused, detail: .reused(group: group, size: ids.count)) }
            }
        }

        return SecurityReport(issues: issues, items: summaries, passwordCount: passwordCount, generatedAt: now)
    }

    /// Logins whose password may be sent (as a 5-character hash prefix) to the breach service.
    /// Re-prompt items are skipped: the user has not verified the master password for them, so
    /// nothing derived from their password leaves the device.
    static func breachCandidates(in items: [VaultItem], collections: [OrgCollection]) -> BreachCandidateSet {
        var candidates: [BreachCandidate] = []
        var revisions: [String: Date] = [:]
        var skipped = 0
        for item in items where item.isInActiveVault {
            guard case .login(let login) = item.content, let password = login.password,
                  item.canViewPassword(in: collections) else { continue }
            guard item.reprompt == 0 else { skipped += 1; continue }
            candidates.append(BreachCandidate(itemID: item.id, password: password))
            revisions[item.id] = item.revisionDate
        }
        return BreachCandidateSet(candidates: candidates, revisions: revisions, skippedProtectedCount: skipped)
    }

    // MARK: - Websites

    /// True for an `http://` address on a public host. Loopback, link-local, private-network
    /// and `.local` hosts are excluded: no public certificate can be issued for them, so
    /// flagging a router's admin page would be noise the user cannot act on.
    static func isInsecureWebsite(_ uri: String) -> Bool {
        let trimmed = uri.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.count > 7, trimmed.prefix(7).lowercased() == "http://",
              let host = URLComponents(string: trimmed)?.host?.lowercased(), !host.isEmpty else { return false }
        return !isLocalHost(host)
    }

    static func isLocalHost(_ rawHost: String) -> Bool {
        let host = rawHost.trimmingCharacters(in: CharacterSet(charactersIn: "[]."))
        if host == "localhost" || host == "::1" { return true }
        for suffix in [".localhost", ".local", ".home.arpa"] where host.hasSuffix(suffix) { return true }
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        let octets = labels.compactMap { UInt8($0) }
        guard labels.count == 4, octets.count == 4 else { return false }
        switch (octets[0], octets[1]) {
        case (127, _), (10, _), (192, 168), (169, 254), (172, 16...31): return true
        default: return false
        }
    }

    // MARK: - Expiry

    /// First day of the card's expiry month; a card is valid through the end of that month.
    static func cardExpiryMonth(_ card: CardContent, calendar: Calendar) -> Date? {
        guard let rawMonth = card.expMonth?.trimmingCharacters(in: .whitespaces), let month = Int(rawMonth),
              (1...12).contains(month),
              let rawYear = card.expYear?.trimmingCharacters(in: .whitespaces), var year = Int(rawYear) else { return nil }
        if rawYear.count <= 2 { year += 2000 }
        guard (2000...2200).contains(year) else { return nil }
        return calendar.date(from: DateComponents(year: year, month: month, day: 1))
    }

    /// The template expiry field (passport, software licence, API credential), else the first
    /// custom text field named like an expiry date: the Expiry Date name from Settings > Custom
    /// Fields (or an earlier one) or a common spelling. With Expiry Date switched off, custom
    /// fields are not read; template dates still count (they belong to Item Type).
    static func documentExpiryDay(_ item: VaultItem, calendar: Calendar,
                                  configuration: FieldIntegrationSettings) -> Date? {
        let fields = item.metadataFields
        // A document can hold several dates (card, e-certificate, period of stay); the first to end counts.
        if let day = item.template(configuration: configuration)?.expiryDates(in: fields).first?.date { return day }
        guard configuration.expiry.isEnabled else { return nil }
        for field in ItemMetadata.unreservedFields(fields, configuration: configuration) where field.type == .text {
            let name = field.name.trimmingCharacters(in: .whitespaces).lowercased()
                .trimmingCharacters(in: CharacterSet(charactersIn: ":"))
            guard configuration.isExpiryFieldName(name) || expiryFieldNames.contains(name), let value = field.value,
                  let day = isoDay(value, calendar: calendar) else { continue }
            return day
        }
        return nil
    }

    /// Strict `yyyy-MM-dd` in UTC, the storage format of template dates (`ItemTemplate.date`).
    /// Parsed by hand: a `DateFormatter` per field is too slow for thousands of items.
    static func isoDay(_ raw: String, calendar: Calendar) -> Date? {
        let value = raw.trimmingCharacters(in: .whitespaces)
        let parts = value.split(separator: "-", omittingEmptySubsequences: false)
        guard value.count == 10, parts.count == 3, parts[0].count == 4, parts[1].count == 2, parts[2].count == 2,
              parts.allSatisfy({ $0.allSatisfy(\.isASCII) && $0.allSatisfy(\.isNumber) }),
              let year = Int(parts[0]), let month = Int(parts[1]), let day = Int(parts[2]) else { return nil }
        let components = DateComponents(year: year, month: month, day: day)
        guard let date = calendar.date(from: components) else { return nil }
        let check = calendar.dateComponents([.year, .month, .day], from: date)
        guard check.year == year, check.month == month, check.day == day else { return nil }
        return date
    }

    // MARK: - Helpers

    static func itemType(of item: VaultItem) -> ItemType {
        switch item.content {
        case .login: .login
        case .card: .card
        case .identity: .identity
        case .secureNote: .secureNote
        case .sshKey: .sshKey
        }
    }
}
