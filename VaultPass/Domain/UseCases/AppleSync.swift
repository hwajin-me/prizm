import Foundation

// Two-way sync with Apple Passwords, built on Credential Exchange.
//
// macOS offers no public API that reads or writes Apple Passwords directly. Both directions go
// through the system transfer: the user exports from Passwords and chooses VaultPass (receive), and
// VaultPass hands items to the system exporter, where the user chooses Passwords (send). macOS asks
// for approval every time. Everything else (matching, comparing, reviewing, saving, recording)
// is VaultPass's job and lives here and in `AppleSyncPlanner`.

// MARK: - Field groups

/// The parts of a login that Apple Passwords keeps. Everything else in a VaultPass item (custom
/// fields, attachments, folder, organization, collections, password history, re-prompt) has no
/// place in Apple Passwords, so a sync never reads it for comparison and never changes it.
nonisolated enum AppleSyncFieldGroup: String, Codable, CaseIterable, Sendable, Comparable {
    case title, username, password, sites, otp, notes, passkeys

    static func < (lhs: Self, rhs: Self) -> Bool {
        (allCases.firstIndex(of: lhs) ?? 0) < (allCases.firstIndex(of: rhs) ?? 0)
    }

    var label: String {
        switch self {
        case .title: "Title"
        case .username: "Username"
        case .password: "Password"
        case .sites: "Websites"
        case .otp: "Verification code"
        case .notes: "Notes"
        case .passkeys: "Passkeys"
        }
    }

    /// Shown only after the user asks, one value at a time.
    var isSecret: Bool { self == .password || self == .otp || self == .notes }
}

/// The comparable values of one login, in memory only. Each group is reduced to the form
/// Apple Passwords keeps, so a round trip through Passwords does not read as a change:
/// websites become their hosts without "www.", line endings and outer whitespace are
/// normalised, and a verification-code seed becomes its secret and parameters.
///
/// Text is compared and digested as UTF-8 bytes. Titles, usernames, notes and websites are
/// first put in Unicode NFC (composed) form, because another app may store "é" decomposed and
/// that is not an edit. Passwords are left byte-exact: two passwords that only look alike are
/// different passwords to a server.
nonisolated struct AppleSyncFields: Equatable, Sendable {
    private(set) var values: [AppleSyncFieldGroup: String] = [:]
    /// Every "host\nusername" pair, lowercased: how an item is found when no link knows it.
    /// Empty without a website.
    let matchKeys: [String]

    /// Nil unless `item` is a login.
    init?(_ item: VaultItem) {
        guard case .login(let login) = item.content else { return nil }
        let sites = Set(login.uris.compactMap { Self.site($0.uri) }).sorted()
        let username = Self.nfc((login.username ?? "").trimmingCharacters(in: .whitespacesAndNewlines))
        var fields: [AppleSyncFieldGroup: String] = [:]
        fields[.title] = Self.nfc(item.name.trimmingCharacters(in: .whitespacesAndNewlines))
        fields[.username] = username
        fields[.password] = login.password ?? ""
        fields[.sites] = sites.joined(separator: "\n")
        fields[.otp] = Self.otp(login.totp)
        fields[.notes] = Self.nfc((login.notes ?? "").replacingOccurrences(of: "\r\n", with: "\n")
            .trimmingCharacters(in: .whitespacesAndNewlines))
        fields[.passkeys] = Set(login.passkeys.map { passkey in
            passkey.credentialId?.base64EncodedString() ?? Self.nfc("\(passkey.rpId ?? "")|\(passkey.userName ?? "")")
        }).sorted().joined(separator: "\n")
        let user = username.lowercased()
        matchKeys = sites.map { $0 + "\n" + user }
        values = fields
    }

    subscript(group: AppleSyncFieldGroup) -> String { values[group] ?? "" }

    /// Byte equality of one group. `String ==` would call NFC and NFD forms equal, which is
    /// right for names and wrong for passwords; the normalisation above already made the
    /// groups that should match equal byte for byte.
    func same(_ group: AppleSyncFieldGroup, as other: AppleSyncFields) -> Bool {
        self[group].utf8.elementsEqual(other[group].utf8)
    }

    private static func nfc(_ text: String) -> String { text.precomposedStringWithCanonicalMapping }

    /// The host of a website without "www.", lowercased; the raw text for non-web addresses.
    static func site(_ text: String) -> String? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let url = URL(string: trimmed).flatMap { $0.host(percentEncoded: false) != nil ? $0 : nil }
            ?? (trimmed.contains("://") ? nil : URL(string: "https://" + trimmed))
        guard let host = url?.host(percentEncoded: false)?.lowercased(), !host.isEmpty else {
            return nfc(trimmed.lowercased())
        }
        return nfc(host.hasPrefix("www.") ? String(host.dropFirst(4)) : host)
    }

    private static func otp(_ seed: String?) -> String {
        guard let seed = seed?.trimmingCharacters(in: .whitespacesAndNewlines), !seed.isEmpty else { return "" }
        guard let configuration = try? TOTPSeedParser.parse(seed) else { return seed }
        return "\(configuration.secret.base64EncodedString()):\(configuration.algorithm):\(configuration.digits):\(configuration.period)"
    }
}

// MARK: - Keyed digests

/// A keyed digest (HMAC) of a value. Only these digests reach the disk: never a value, never a
/// plain hash, which would let anyone holding the file test guesses of short secrets.
nonisolated protocol AppleSyncKeyedHasher: Sendable {
    func digest(_ value: String, domain: String) -> String
}

// MARK: - Persistent state

/// What the last sync agreed on for one pair of items.
///
/// Security goal: enough to tell later what changed on which side, and nothing readable.
/// Identity and fields are stored as keyed digests (`AppleSyncKeyedHasher`); the VaultPass item ID
/// is the only plain identifier, and it is already in the vault.
nonisolated struct AppleSyncLink: Codable, Equatable, Sendable {
    var itemID: String
    /// Digest of the Credential Exchange item identity Passwords sent. Passwords is not known
    /// to keep it stable, so it is only the first way of finding the item.
    var exchangeKey: String?
    /// Digests of every website + username pair of the item: the fallback way of finding it.
    var appleKeys: [String] = []
    /// Group raw value → digest of the value both sides last agreed on.
    var base: [String: String]
    var vaultpassRevision: Date
    var syncedAt: Date
    /// Sent to Passwords and not yet seen there.
    var pending: AppleSyncPendingSend?
}

/// A send whose arrival can only be confirmed by the next receive: the system reports neither
/// the app the user chose nor what that app stored.
nonisolated struct AppleSyncPendingSend: Codable, Equatable, Sendable {
    var fingerprints: [String: String]
    var attemptID: UUID
    var sentAt: Date
    /// False while the hand-over runs, and after an interruption or an unclear end: the items
    /// may or may not have arrived.
    var handedOff: Bool
}

/// The steps of one sync. Persisted before each step so a quit, crash or lock leaves a record
/// the next start can explain.
nonisolated struct AppleSyncAttempt: Codable, Equatable, Sendable {
    nonisolated enum Phase: String, Codable, Sendable {
        /// `readyToSend`: Passwords' changes are saved; VaultPass's are not sent yet.
        case waitingForTransfer, reviewing, saving, readyToSend, sending, finished, stopped
    }
    var id: UUID
    var phase: Phase
    var startedAt: Date
    var updatedAt: Date

    var isInterrupted: Bool { phase == .reviewing || phase == .saving || phase == .sending }
}

/// Everything kept between syncs for one server account, on this Mac only.
nonisolated struct AppleSyncState: Codable, Equatable, Sendable {
    var version = 1
    var links: [AppleSyncLink] = []
    var lastSync: Date?
    /// The sending app's identifier at the first sync, so a transfer from another app is noticed.
    var exporterIdentifier: String?
    var attempt: AppleSyncAttempt?
    /// Items left for review at the end of the last sync.
    var openReview = 0
    var reminder: AppleSyncReminder = .off

    init(links: [AppleSyncLink] = []) { self.links = links }
}

/// Load, save and forget the sync state; the keyed digests come from the same place, because
/// the key is part of what sign-out removes.
nonisolated protocol AppleSyncStateStore: Sendable {
    /// Whether this account ever synced on this Mac. Cheap: no decoding, no Keychain.
    func exists(scope: String) async -> Bool
    func load(scope: String) async throws -> AppleSyncState
    func save(_ state: AppleSyncState, scope: String) async throws
    func hasher(scope: String) async throws -> any AppleSyncKeyedHasher
    /// Removes every account's state and the digest key. Called when the last account signs out.
    func clearAll() async throws
    /// Removes one account's state when it signs out while others stay signed in. The digest
    /// key stays: the other accounts' links are digests under it.
    func clear(scope: String) async throws
}

/// The Apple Passwords sync scope of one account: its server and local account ID, so two
/// accounts (or one user ID on two servers) never share links.
nonisolated enum AppleSyncScope {
    static func of(_ account: Account) -> String {
        account.serverEnvironment.base.absoluteString + "\n" + account.userId
    }
}

/// Problems with the sync record that only starting over fixes.
nonisolated enum AppleSyncStoreError: Error, Equatable, LocalizedError {
    /// The record cannot be read.
    case damaged
    /// The record exists but its digest key is gone from the Keychain (restored or migrated
    /// Mac, Keychain reset). A new key would make every link look new and duplicate items, so
    /// none is made without the user's go-ahead.
    case keyMissing

    var errorDescription: String? {
        switch self {
        case .damaged:
            "The Apple Passwords sync record on this Mac is damaged. Choose Start Over to rebuild it from the next sync."
        case .keyMissing:
            "The key of the Apple Passwords sync record is missing from the Keychain, so earlier links cannot be read. Choose Start Over to rebuild them from the next sync."
        }
    }
}

// MARK: - Received items

/// One login received from Passwords, in memory for the length of one sync.
nonisolated struct AppleSyncIncomingItem: Identifiable, Sendable {
    let id: String
    /// The received login. Its draft, which carries received passkeys, stays with the caller.
    let item: VaultItem
    /// The Credential Exchange identity (already a digest of the exporter, account and item
    /// IDs); keyed again before it is stored.
    let exchangeKey: String?
}

// MARK: - Review

/// One line of the review.
nonisolated struct AppleSyncRow: Identifiable, Equatable, Sendable {
    nonisolated enum Kind: String, Sendable {
        /// Only in Passwords: import it.
        case newFromApple
        /// Only in VaultPass: send it.
        case newInVaultPass
        /// Changed on one side, or on both in different groups.
        case update
        /// The same group changed differently on both sides: the user chooses.
        case conflict
        /// Linked, and Passwords did not send it. Maybe only some items were exported.
        case missingInApple
        /// Linked, and the VaultPass item is in the trash or gone.
        case missingInVaultPass
        /// Looks like an item on the other side, but identity cannot be proven.
        case possibleDuplicate
        /// Cannot take part; `reason` says why.
        case held
        case unchanged
    }

    let id: String
    var kind: Kind
    var title: String
    var itemID: String?
    var incomingID: String?
    var toVaultPass: [AppleSyncFieldGroup] = []
    var toApple: [AppleSyncFieldGroup] = []
    var conflicts: [AppleSyncFieldGroup] = []
    var candidates: [String] = []
    var reason: String?
    var needsMasterPassword = false
    /// VaultPass's revision when the review was built; a save goes ahead only while it is current.
    var reviewedRevision: Date?
    /// The keyed digests of what Passwords sent, which become the base once saved.
    var appleFingerprints: [String: String] = [:]
    var exchangeKey: String?
    var appleKeys: [String] = []
}

nonisolated struct AppleSyncPlan: Sendable {
    var rows: [AppleSyncRow] = []
    /// Links that change without any write: confirmed sends, agreed values, proven identities.
    var linkRefreshes: [AppleSyncLink] = []
}

// MARK: - Between syncs

nonisolated struct AppleSyncStatus: Equatable, Sendable {
    var lastSync: Date?
    /// VaultPass logins new or changed since the last sync.
    var waitingToSend = 0
    /// Sent and not yet seen in Passwords.
    var awaitingConfirmation = 0
    var toReview = 0
    var interrupted: AppleSyncAttempt.Phase?
}

/// When to remind the user that a sync is due. VaultPass never syncs on its own.
nonisolated enum AppleSyncReminder: String, Codable, CaseIterable, Sendable {
    case off, weekly, monthly, whenChangesWait

    var label: String {
        switch self {
        case .off: "Off"
        case .weekly: "Weekly"
        case .monthly: "Monthly"
        case .whenChangesWait: "When changes wait to be sent"
        }
    }

    /// The next reminder, never earlier than a minute from `now`; nil for none.
    func nextDate(lastSync: Date?, waiting: Int, now: Date, calendar: Calendar) -> Date? {
        let from = lastSync ?? now
        let due: Date?
        switch self {
        case .off: due = nil
        case .weekly: due = calendar.date(byAdding: .day, value: 7, to: from)
        case .monthly: due = calendar.date(byAdding: .month, value: 1, to: from)
        // A day's grace, so a burst of edits leads to one reminder, not one per edit.
        case .whenChangesWait: due = waiting > 0 ? calendar.date(byAdding: .day, value: 1, to: from) : nil
        }
        guard let due else { return nil }
        return max(due, now.addingTimeInterval(60))
    }
}

/// Delivers the reminder; implemented with local notifications in the app layer.
@MainActor
protocol AppleSyncReminderScheduling: AnyObject {
    /// Asks macOS for permission to notify; false when the user declined.
    func requestPermission() async -> Bool
    /// Replaces any scheduled reminder; nil removes it. The text names counts only. False when
    /// a reminder was due and macOS did not accept it.
    func schedule(at date: Date?, waiting: Int) async -> Bool
}
