import Foundation

/// Bitwarden organization policy types. Raw values match the Bitwarden server's `PolicyType`
/// enum (src/Core/AdminConsole/Enums/PolicyType.cs). Types VaultPass does not know are dropped
/// when the sync is mapped (`PolicyMapper`), never guessed at.
nonisolated enum PolicyType: Int, Equatable, Hashable, CaseIterable, Sendable {
    case twoFactorAuthentication = 0
    case masterPassword = 1
    case passwordGenerator = 2
    case singleOrganization = 3
    case requireSSO = 4
    /// "Remove individual vault": new items must belong to an organization.
    case personalOwnership = 5
    case disableSend = 6
    case sendOptions = 7
    case resetPassword = 8
    case maximumVaultTimeout = 9
    case disablePersonalVaultExport = 10
}

/// Minimums an organization sets for generated passwords (policy data of `.passwordGenerator`).
/// Zero and false mean "no requirement".
nonisolated struct PasswordGeneratorPolicy: Equatable, Hashable, Sendable {
    /// What the generator should offer first.
    nonisolated enum Kind: String, Equatable, Hashable, Sendable {
        case password, passphrase
    }

    var defaultKind: Kind?
    var minLength = 0
    var useUppercase = false
    var useLowercase = false
    var useNumbers = false
    var useSpecial = false
    var minNumbers = 0
    var minSpecial = 0
    var minNumberWords = 0
    var capitalize = false
    var includeNumber = false

    init(defaultKind: Kind? = nil, minLength: Int = 0, useUppercase: Bool = false, useLowercase: Bool = false,
         useNumbers: Bool = false, useSpecial: Bool = false, minNumbers: Int = 0, minSpecial: Int = 0,
         minNumberWords: Int = 0, capitalize: Bool = false, includeNumber: Bool = false) {
        self.defaultKind = defaultKind
        self.minLength = minLength
        self.useUppercase = useUppercase
        self.useLowercase = useLowercase
        self.useNumbers = useNumbers
        self.useSpecial = useSpecial
        self.minNumbers = minNumbers
        self.minSpecial = minSpecial
        self.minNumberWords = minNumberWords
        self.capitalize = capitalize
        self.includeNumber = includeNumber
    }
}

/// One enabled policy of an organization the user belongs to, with the settings VaultPass enforces.
/// Only the fields of its own type are set.
nonisolated struct OrganizationPolicy: Equatable, Hashable, Sendable {
    let organizationId: String
    let type: PolicyType
    /// `.passwordGenerator` only.
    var passwordGenerator: PasswordGeneratorPolicy?
    /// `.sendOptions` only: Sends must show the sender's email address.
    var disableHideEmail = false
    /// `.maximumVaultTimeout` only: the longest auto-lock delay allowed, in minutes.
    var maximumVaultTimeoutMinutes: Int?

    init(organizationId: String, type: PolicyType, passwordGenerator: PasswordGeneratorPolicy? = nil,
         disableHideEmail: Bool = false, maximumVaultTimeoutMinutes: Int? = nil) {
        self.organizationId = organizationId
        self.type = type
        self.passwordGenerator = passwordGenerator
        self.disableHideEmail = disableHideEmail
        self.maximumVaultTimeoutMinutes = maximumVaultTimeoutMinutes
    }
}
