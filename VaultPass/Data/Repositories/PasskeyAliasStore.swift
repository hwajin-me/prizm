import Foundation
import CryptoKit

/// Credential identifiers never enter settings or iCloud; only their SHA-256 digest does.
nonisolated enum PasskeyAliasStore {
    enum Failure: LocalizedError {
        case capacity
        var errorDescription: String? { "The passkey display name limit has been reached." }
    }
    static func key(_ credentialID: Data) -> String {
        SHA256.hash(data: credentialID).map { String(format: "%02x", $0) }.joined()
    }
    static func set(_ alias: String, credentialID: Data, in settings: inout AppSettings,
                    now: Date = Date(), writer: String = UUID().uuidString) throws {
        let key = key(credentialID)
        let name = PasskeyAlias.normalized(alias)
        // Removal markers do not count: `bounded` evicts the oldest ones to make room for a name.
        let others = settings.passkeyAliases.filter { $0.key != key && $0.value.value != nil }.count
        guard name == nil || others < PasskeyAlias.limit else { throw Failure.capacity }
        let observed = settings.passkeyAliases.values.map(\.modifiedAt).max() ?? .distantPast
        let date = max(now, observed.addingTimeInterval(0.001))
        settings.passkeyAliases[key] = PasskeyAlias(value: name, modifiedAt: date, writer: writer)
        settings.passkeyAliases = PasskeyAlias.bounded(settings.passkeyAliases)
    }
}
