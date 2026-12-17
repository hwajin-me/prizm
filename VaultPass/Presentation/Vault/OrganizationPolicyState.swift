import Foundation
import Observation

/// The organization policies in force for the unlocked account, for the places that cannot
/// ask the vault themselves: the Settings window, the auto-lock timer, the password generator,
/// the Send and item editors.
///
/// A mirror, not the source: the vault holds each account's policies (`VaultRepository`,
/// cleared on lock and sign-out). This copy is refreshed with the organizations after every
/// sync and reset when the vault locks, so a locked or switched account never leaves its
/// rules behind.
@Observable
@MainActor
final class OrganizationPolicyState {
    static let shared = OrganizationPolicyState()

    private(set) var effective = EffectivePolicies.none

    func update(_ policies: EffectivePolicies) {
        // Assign only on change: every view reading a policy redraws on assignment.
        if policies != effective { effective = policies }
    }

    func clear() { update(.none) }
}
