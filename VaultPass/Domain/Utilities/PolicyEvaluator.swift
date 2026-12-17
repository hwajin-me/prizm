import Foundation

/// What the organization policies that apply to this user require, combined across all of the
/// user's organizations. Built by `PolicyEvaluator`; `.none` when nothing applies.
nonisolated struct EffectivePolicies: Equatable, Sendable {
    static let none = EffectivePolicies()

    /// Organizations whose "Remove individual vault" policy applies; new items must be saved
    /// to one of the user's organizations.
    var personalOwnershipOrganizationIds: [String] = []
    var sendDisabled = false
    var hideEmailDisabled = false
    /// Combined generator minimums (the strictest of each); nil when no policy sets any.
    var passwordGenerator: PasswordGeneratorPolicy?
    /// Shortest maximum auto-lock delay in minutes; nil when no policy caps it.
    var maximumVaultTimeoutMinutes: Int?
    var personalVaultExportDisabled = false
    /// Names of the organizations that impose each policy, sorted, so a restriction can say
    /// who asks for it instead of an anonymous "an organization".
    var enforcingOrganizations: [PolicyType: [String]] = [:]

    var requiresOrganizationOwnership: Bool { !personalOwnershipOrganizationIds.isEmpty }

    /// "Required by Smith Family." / "Required by Smith Family and Acme."; nil when the
    /// organization names are not known.
    func attribution(_ type: PolicyType) -> String? {
        guard let names = enforcingOrganizations[type], !names.isEmpty else { return nil }
        return "Required by \(names.formatted(.list(type: .and)))."
    }

    /// `message` followed by who requires it, when known.
    func attributed(_ message: String, _ type: PolicyType) -> String {
        attribution(type).map { message + " " + $0 } ?? message
    }

    init(personalOwnershipOrganizationIds: [String] = [], sendDisabled: Bool = false, hideEmailDisabled: Bool = false,
         passwordGenerator: PasswordGeneratorPolicy? = nil, maximumVaultTimeoutMinutes: Int? = nil,
         personalVaultExportDisabled: Bool = false) {
        self.personalOwnershipOrganizationIds = personalOwnershipOrganizationIds
        self.sendDisabled = sendDisabled
        self.hideEmailDisabled = hideEmailDisabled
        self.passwordGenerator = passwordGenerator
        self.maximumVaultTimeoutMinutes = maximumVaultTimeoutMinutes
        self.personalVaultExportDisabled = personalVaultExportDisabled
    }
}

/// An organization, and the collections in it, for a new item.
nonisolated struct OwnerChoice: Equatable, Sendable {
    let organizationId: String
    let collectionIds: [String]
}

/// Decides which organization policies apply to this user and what they require locally.
///
/// Security goal: honour the organization's rules on this device (where new items are saved,
/// Sends, generator minimums, auto-lock, exports). The server stays the authority; this only
/// keeps VaultPass from offering what the organization forbids. Exemptions follow the official
/// Bitwarden clients (`PolicyService.isExemptFromPolicy`):
/// - Password generator: applies to everyone.
/// - Maximum vault timeout: everyone except owners.
/// - Every other policy: everyone except owners and admins. Custom roles are not exempt:
///   their "manage policies" permission is not in the sync data, so deny by default.
/// Policies of organizations the user is not a member of (or whose role is unknown) are ignored.
nonisolated enum PolicyEvaluator {
    static let personalOwnershipMessage =
        "An organization policy requires new items to be saved to an organization. Choose an organization as the owner."
    static let sendDisabledMessage =
        "An organization policy does not allow creating or editing Sends. You can still delete existing Sends."
    static let personalExportMessage =
        "An organization policy does not allow exporting items from your personal vault."

    static func isExempt(_ type: PolicyType, role: OrgRole) -> Bool {
        switch type {
        case .passwordGenerator: false
        case .maximumVaultTimeout: role == .owner
        default: role == .owner || role == .admin
        }
    }

    static func effective(policies: [OrganizationPolicy], organizations: [Organization]) -> EffectivePolicies {
        let members = Dictionary(organizations.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        var result = EffectivePolicies()
        for policy in policies {
            guard let organization = members[policy.organizationId],
                  !isExempt(policy.type, role: organization.role) else { continue }
            if requiresSomething(policy) {
                var names = result.enforcingOrganizations[policy.type] ?? []
                if !names.contains(organization.name) { names.append(organization.name) }
                result.enforcingOrganizations[policy.type] = names
            }
            switch policy.type {
            case .personalOwnership:
                if !result.personalOwnershipOrganizationIds.contains(policy.organizationId) {
                    result.personalOwnershipOrganizationIds.append(policy.organizationId)
                }
            case .disableSend:
                result.sendDisabled = true
            case .sendOptions:
                result.hideEmailDisabled = result.hideEmailDisabled || policy.disableHideEmail
            case .passwordGenerator:
                if let minimums = policy.passwordGenerator {
                    result.passwordGenerator = combine(result.passwordGenerator, minimums)
                }
            case .maximumVaultTimeout:
                if let minutes = policy.maximumVaultTimeoutMinutes, minutes > 0 {
                    result.maximumVaultTimeoutMinutes = min(result.maximumVaultTimeoutMinutes ?? minutes, minutes)
                }
            case .disablePersonalVaultExport:
                result.personalVaultExportDisabled = true
            case .twoFactorAuthentication, .masterPassword, .singleOrganization, .requireSSO, .resetPassword:
                // Enforced by the server or at sign-in; nothing to apply in an unlocked vault.
                break
            }
        }
        result.personalOwnershipOrganizationIds.sort()
        for type in result.enforcingOrganizations.keys {
            result.enforcingOrganizations[type]?.sort { $0.localizedStandardCompare($1) == .orderedAscending }
        }
        return result
    }

    /// Whether a policy asks for anything VaultPass enforces (a Send options policy that leaves
    /// hiding the email allowed, or a timeout without a value, names no one).
    private static func requiresSomething(_ policy: OrganizationPolicy) -> Bool {
        switch policy.type {
        case .personalOwnership, .disableSend, .disablePersonalVaultExport: true
        case .sendOptions: policy.disableHideEmail
        case .passwordGenerator: policy.passwordGenerator != nil
        case .maximumVaultTimeout: (policy.maximumVaultTimeoutMinutes ?? 0) > 0
        case .twoFactorAuthentication, .masterPassword, .singleOrganization, .requireSSO, .resetPassword: false
        }
    }

    /// The strictest of two sets of minimums: larger numbers, any required character set, and
    /// passphrase over password as the default (a passphrase policy is the more specific ask).
    static func combine(_ current: PasswordGeneratorPolicy?, _ next: PasswordGeneratorPolicy) -> PasswordGeneratorPolicy {
        guard let current else { return next }
        let kind: PasswordGeneratorPolicy.Kind? = [current.defaultKind, next.defaultKind].contains(.passphrase)
            ? .passphrase : (current.defaultKind ?? next.defaultKind)
        return PasswordGeneratorPolicy(
            defaultKind: kind,
            minLength: max(current.minLength, next.minLength),
            useUppercase: current.useUppercase || next.useUppercase,
            useLowercase: current.useLowercase || next.useLowercase,
            useNumbers: current.useNumbers || next.useNumbers,
            useSpecial: current.useSpecial || next.useSpecial,
            minNumbers: max(current.minNumbers, next.minNumbers),
            minSpecial: max(current.minSpecial, next.minSpecial),
            minNumberWords: max(current.minNumberWords, next.minNumberWords),
            capitalize: current.capitalize || next.capitalize,
            includeNumber: current.includeNumber || next.includeNumber)
    }

    // MARK: - Rules

    /// Why a new item cannot be saved with this owner, or nil when it can. Existing personal
    /// items stay editable: the policy governs where new items go, as in the Bitwarden clients.
    static func creationRefusal(organizationId: String?, policies: EffectivePolicies) -> String? {
        organizationId == nil && policies.requiresOrganizationOwnership
            ? policies.attributed(personalOwnershipMessage, .personalOwnership) : nil
    }

    /// Why Sends cannot be created or edited, or nil.
    static func sendRefusal(policies: EffectivePolicies) -> String? {
        policies.sendDisabled ? policies.attributed(sendDisabledMessage, .disableSend) : nil
    }

    /// Where a new item goes when it may not be personal: an organization whose policy asks
    /// for it (else any of the user's organizations), alphabetically first, in its first
    /// collection the user can write to. Nil when the user has no organization.
    static func defaultOwner(organizations: [Organization], collections: [OrgCollection],
                             policies: EffectivePolicies) -> OwnerChoice? {
        let sorted = organizations.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
        let preferred = sorted.filter { policies.personalOwnershipOrganizationIds.contains($0.id) }
        guard let organization = preferred.first ?? sorted.first else { return nil }
        return OwnerChoice(organizationId: organization.id,
                           collectionIds: defaultCollections(in: organization.id, collections: collections))
    }

    /// The first writable collection of an organization, alphabetically; empty when none.
    static func defaultCollections(in organizationId: String, collections: [OrgCollection]) -> [String] {
        collections
            .filter { $0.organizationId == organizationId && !$0.readOnly }
            .sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
            .prefix(1).map(\.id)
    }

    /// Why exporting these items is refused, or nil. A personal item in the selection is enough.
    static func exportRefusal(organizationIds: [String?], policies: EffectivePolicies) -> String? {
        policies.personalVaultExportDisabled && organizationIds.contains(where: { $0 == nil })
            ? policies.attributed(personalExportMessage, .disablePersonalVaultExport) : nil
    }

    /// Why the generator cannot meet these minimums, or nil. Bitwarden's own ranges (128
    /// characters, 9 digits, 9 symbols, 20 words) always fit; anything beyond is refused with
    /// this message instead of generating something shorter than required.
    static func generatorProblem(_ policy: PasswordGeneratorPolicy?) -> String? {
        guard let policy else { return nil }
        let lengths = PasswordGenerator.lengthRange
        let words = PasswordGenerator.wordCountRange
        if policy.minLength > lengths.upperBound || requiredCharacters(policy) > lengths.upperBound {
            return "Your organization requires longer passwords than VaultPass can generate (up to \(lengths.upperBound) characters)."
        }
        if policy.minNumberWords > words.upperBound {
            return "Your organization requires more passphrase words than VaultPass can generate (up to \(words.upperBound))."
        }
        return nil
    }

    /// Characters a policy guarantees: one per required letter case, and the required number
    /// of digits and symbols (at least one when the set is required).
    static func requiredCharacters(_ policy: PasswordGeneratorPolicy) -> Int {
        (policy.useUppercase ? 1 : 0) + (policy.useLowercase ? 1 : 0)
            + max(policy.minNumbers, policy.useNumbers ? 1 : 0) + max(policy.minSpecial, policy.useSpecial ? 1 : 0)
    }

    /// The generator settings raised to an organization's minimums: longer, more words, every
    /// required character set on, at least the required digits and symbols. Settings already
    /// stricter are kept, and a minimum is never lowered to fit the generator: check
    /// `generatorProblem` first; the generator refuses what it cannot make.
    static func applying(_ policy: PasswordGeneratorPolicy?, to config: PasswordGeneratorConfig) -> PasswordGeneratorConfig {
        guard let policy else { return config }
        var result = config
        result.includeUppercase = config.includeUppercase || policy.useUppercase
        result.includeLowercase = config.includeLowercase || policy.useLowercase
        result.includeDigits = config.includeDigits || policy.useNumbers || policy.minNumbers > 0
        result.includeSymbols = config.includeSymbols || policy.useSpecial || policy.minSpecial > 0
        result.minimumDigits = max(config.minimumDigits, policy.minNumbers)
        result.minimumSymbols = max(config.minimumSymbols, policy.minSpecial)
        // Every guaranteed character fits: one per letter case that is on, plus digits and symbols.
        let guaranteed = (result.includeUppercase ? 1 : 0) + (result.includeLowercase ? 1 : 0)
            + (result.includeDigits ? result.minimumDigits : 0) + (result.includeSymbols ? result.minimumSymbols : 0)
        result.length = max(config.length, policy.minLength, guaranteed)
        result.wordCount = max(config.wordCount, policy.minNumberWords)
        result.capitalize = config.capitalize || policy.capitalize
        result.includeNumber = config.includeNumber || policy.includeNumber
        return result
    }

    /// Auto-lock choices (seconds, 0 = Never) allowed under a maximum. Never and longer delays
    /// are removed and the maximum itself is offered, so there is always a choice at the limit.
    static func lockTimeoutOptions(_ options: [Double], maximumMinutes: Int?) -> [Double] {
        guard let maximumMinutes, maximumMinutes > 0 else { return options }
        let cap = Double(maximumMinutes) * 60
        var allowed = options.filter { $0 > 0 && $0 <= cap }
        if !allowed.contains(cap) { allowed.append(cap) }
        return allowed.sorted()
    }

    /// The auto-lock delay in force: the user's choice, shortened to the maximum (Never counts
    /// as longer than any maximum).
    static func cappedLockTimeout(_ seconds: Double, maximumMinutes: Int?) -> Double {
        guard let maximumMinutes, maximumMinutes > 0 else { return seconds }
        let cap = Double(maximumMinutes) * 60
        return seconds <= 0 ? cap : min(seconds, cap)
    }
}
