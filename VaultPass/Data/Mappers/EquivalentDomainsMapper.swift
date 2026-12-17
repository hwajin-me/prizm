import Foundation
import os

/// Maps the sync response's `domains` to the account's `EquivalentDomains`: the user's own
/// groups plus every global group the user did not turn off (Bitwarden clients do the same in
/// `getEquivalentDomains`).
nonisolated enum EquivalentDomainsMapper {
    static func map(_ raw: RawDomains?) -> EquivalentDomains {
        guard let raw else { return .none }
        let global = raw.globalEquivalentDomains.filter { !$0.excluded }.map(\.domains)
        return EquivalentDomains(groups: raw.equivalentDomains + global)
    }
}

/// Publishes the matching state of the decrypted vault to this process's URI matcher, and
/// points the matcher's pattern warnings at the log. Kept with the mapper because every
/// target that decodes the sync response (app, AutoFill, Safari) also configures matching.
nonisolated enum URIMatchConfiguration {
    private static let logger = Logger(subsystem: "com.vaultpass", category: "URIMatch")

    /// After a sync, a restore from the offline snapshot, or an AutoFill unlock.
    static func apply(_ domains: EquivalentDomains,
                      environment: URIMatchEnvironment = .shared, patterns: URIPatternMatcher = .shared) {
        installReporter(on: patterns)
        environment.replaceEquivalentDomains(domains)
        logger.info("Equivalent domains: \(domains.groups.count, privacy: .public) group(s)")
    }

    /// Lock, sign-out and account switch: the next account starts without these groups.
    static func reset(environment: URIMatchEnvironment = .shared) {
        environment.replaceEquivalentDomains(.none)
    }

    /// Only the kind of rejection is logged: a pattern or address could name a site.
    static func installReporter(on patterns: URIPatternMatcher = .shared) {
        patterns.setReporter { rejection in
            logger.warning("URI regular expression ignored: \(rejection.rawValue, privacy: .public)")
        }
    }
}
