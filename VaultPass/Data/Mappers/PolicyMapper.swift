import Foundation
import os.log

/// Translates sync policies into Domain `OrganizationPolicy` values.
///
/// Disabled policies are dropped (they require nothing). Unknown policy types are dropped and
/// logged at debug level: new server policy types appear regularly, and an unknown rule cannot
/// be enforced correctly, only guessed at. Exemptions by role are applied later, by
/// `PolicyEvaluator`, which knows the user's organizations.
nonisolated enum PolicyMapper {
    private static let logger = Logger(subsystem: "com.vaultpass", category: "PolicyMapper")

    static func map(_ raw: [RawPolicy]) -> [OrganizationPolicy] {
        raw.compactMap { policy in
            guard policy.enabled else { return nil }
            guard let type = PolicyType(rawValue: policy.type) else {
                logger.debug("Ignoring unknown policy type \(policy.type, privacy: .public)")
                return nil
            }
            var mapped = OrganizationPolicy(organizationId: policy.organizationId, type: type)
            let data = policy.data
            switch type {
            case .passwordGenerator:
                mapped.passwordGenerator = PasswordGeneratorPolicy(
                    defaultKind: data.defaultType.flatMap { PasswordGeneratorPolicy.Kind(rawValue: $0.lowercased()) },
                    minLength: max(0, data.minLength ?? 0),
                    useUppercase: data.useUpper ?? false,
                    useLowercase: data.useLower ?? false,
                    useNumbers: data.useNumbers ?? false,
                    useSpecial: data.useSpecial ?? false,
                    minNumbers: max(0, data.minNumbers ?? 0),
                    minSpecial: max(0, data.minSpecial ?? 0),
                    minNumberWords: max(0, data.minNumberWords ?? 0),
                    capitalize: data.capitalize ?? false,
                    includeNumber: data.includeNumber ?? false)
            case .sendOptions:
                mapped.disableHideEmail = data.disableHideEmail ?? false
            case .maximumVaultTimeout:
                // A policy without a usable value caps nothing rather than locking at once.
                mapped.maximumVaultTimeoutMinutes = data.minutes.flatMap { $0 > 0 ? $0 : nil }
            default:
                break
            }
            return mapped
        }
    }
}
