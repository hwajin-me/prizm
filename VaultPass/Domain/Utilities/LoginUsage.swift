import Foundation

/// When each login was last filled, shared by the app, the credential provider and the Safari
/// extension through the App Group, for the "recently used" ordering.
///
/// Holds only item IDs and dates: no names, usernames, hosts or other vault data. Bounded to
/// `limit` entries (oldest dropped). Writes are best effort: two extensions filling at the
/// same instant may drop one date, which only affects ordering.
/// The app must call `clear()` on sign-out and on an account or server change.
///
/// Read defensively: another process can write the App Group, so entries of the wrong type,
/// ids that are not item identifiers, dates in the future (beyond a small clock skew) and
/// anything past `limit` are dropped. Tampering can only change the order of offered logins,
/// never which logins match a site, so the map is validated rather than authenticated.
nonisolated enum LoginUsage {
    static let key = "autofill.lastUsed"
    static let limit = 500

    /// Clock skew tolerated between processes before a date counts as "in the future".
    static let futureTolerance: TimeInterval = 300

    static func lastUsed(in store: UserDefaults? = SharedPreferences.store, now: Date = Date()) -> [String: Date] {
        validated(store?.dictionary(forKey: key), now: now).mapValues { Date(timeIntervalSince1970: $0) }
    }

    private static func validated(_ raw: [String: Any]?, now: Date) -> [String: Double] {
        guard let raw else { return [:] }
        let latest = now.timeIntervalSince1970 + futureTolerance
        var entries: [String: Double] = [:]
        for (id, value) in raw {
            guard isItemID(id), let seconds = (value as? NSNumber)?.doubleValue, seconds.isFinite,
                  seconds > 0, seconds <= latest else { continue }
            entries[id] = seconds
        }
        guard entries.count > limit else { return entries }
        return Dictionary(uniqueKeysWithValues: entries.sorted { $0.value > $1.value }.prefix(limit).map { ($0.key, $0.value) })
    }

    /// Vault item ids are UUIDs; accept their character set and length only.
    static func isItemID(_ value: String) -> Bool {
        (1...64).contains(value.count) && value.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") }
    }

    static func record(itemID: String, at date: Date = Date(), in store: UserDefaults? = SharedPreferences.store) {
        guard let store, isItemID(itemID) else { return }
        var stored = validated(store.dictionary(forKey: key), now: date)
        stored[itemID] = date.timeIntervalSince1970
        if stored.count > limit {
            let keep = stored.sorted { $0.value > $1.value }.prefix(limit)
            stored = Dictionary(uniqueKeysWithValues: keep.map { ($0.key, $0.value) })
        }
        store.set(stored, forKey: key)
    }

    static func clear(in store: UserDefaults? = SharedPreferences.store) {
        store?.removeObject(forKey: key)
    }
}
