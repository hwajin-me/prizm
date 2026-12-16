import Foundation

/// A non-secret place where a search term was found. Its `displayName` may be shown to the
/// user ("Matched in Notes"); a concealed field is never reported by name.
nonisolated enum VaultSearchField: Hashable, Sendable {
    case name
    case username
    case email
    case websiteHost
    case website
    case notes
    /// A visible custom field, by its user-visible label (template label or field name).
    case customField(String)
    case cardholderName
    case cardBrand
    case cardNumberEnding
    case cardExpiry
    case phone
    /// Any other identity field, by its label ("Address", "Company", …).
    case identity(String)
    case sshFingerprint
    case sshComment
    case passkeySite
    case passkeyUser
    case folder
    case collection
    case organization
    case attachment
    case itemType
    case label
    case signInWith
    case created
    case modified

    var displayName: String {
        switch self {
        case .name: "Name"
        case .username: "Username"
        case .email: "Email"
        case .websiteHost, .website: "Website"
        case .notes: "Notes"
        case .customField(let label), .identity(let label): label
        case .cardholderName: "Cardholder Name"
        case .cardBrand: "Brand"
        case .cardNumberEnding: "Card Number"
        case .cardExpiry: "Expiration"
        case .phone: "Phone"
        case .sshFingerprint: "Fingerprint"
        case .sshComment: "Public Key Comment"
        case .passkeySite, .passkeyUser: "Passkey"
        case .folder: "Folder"
        case .collection: "Collection"
        case .organization: "Organization"
        case .attachment: "Attachments"
        case .itemType: "Item Type"
        case .label: "Labels"
        case .signInWith: "Sign in with"
        case .created: "Date Created"
        case .modified: "Date Modified"
        }
    }

    /// Ranking tier when matched anywhere but the start of the name (tier 0):
    /// 1 name, 2 username, email or website host, 3 everything else. Concealed matches are 4.
    var tier: Int {
        switch self {
        case .name: 1
        case .username, .email, .websiteHost: 2
        default: 3
        }
    }

    /// Fields searched by `user:`.
    var isUser: Bool {
        switch self {
        case .username, .email, .passkeyUser: true
        default: false
        }
    }

    /// Fields searched by `url:`.
    var isWebsite: Bool {
        switch self {
        case .websiteHost, .website: true
        default: false
        }
    }
}

/// Why an item is in the results, for a "Matched in …" line under the row.
nonisolated struct VaultSearchMatch: Equatable, Sendable {
    /// The non-secret field of the weakest-matching term; nil when only a hidden field matched.
    let field: VaultSearchField?
    /// True when a term matched only in a password, hidden field or other concealed value.
    /// The value and the field's name are never reported.
    let inHiddenField: Bool

    /// Nil when everything matched in the item name, which needs no explanation.
    var summary: String? {
        if inHiddenField { return "Matched in a hidden field" }
        guard let field, field != .name else { return nil }
        return "Matched in \(field.displayName)"
    }
}

/// Ranked results: `items` in display order, `matches` keyed by item ID.
nonisolated struct VaultSearchResults: Equatable, Sendable {
    let items: [VaultItem]
    let matches: [String: VaultSearchMatch]

    init(items: [VaultItem], matches: [String: VaultSearchMatch] = [:]) {
        self.items = items
        self.matches = matches
    }

    static let empty = VaultSearchResults(items: [])
}
