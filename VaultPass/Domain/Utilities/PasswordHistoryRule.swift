import Foundation

/// Which values an edited item retires into its Password History, the way official Bitwarden
/// clients do it, so the history VaultPass writes reads the same everywhere.
///
/// - A login's previous password, when it was not empty and the save changes or clears it.
/// - Each hidden custom field whose value leaves the item (changed, renamed or removed),
///   stored as "<field name>: <old value>" (Bitwarden's format for hidden fields).
/// - Newest first, at most `maximumEntries` (Bitwarden keeps 5).
///
/// The history is part of the cipher and is encrypted with it by `CipherMapper`; this type
/// only decides on plaintext and never stores or logs a value.
nonisolated enum PasswordHistoryRule {
    static let maximumEntries = 5

    nonisolated struct Retired: Equatable, Sendable {
        nonisolated enum Kind: Equatable, Sendable {
            case password
            case hiddenField(name: String)
        }
        let kind: Kind
        /// The text stored in the history entry.
        let value: String
    }

    nonisolated struct Field: Equatable, Sendable {
        let name: String
        let value: String?
        let isHidden: Bool

        init(name: String, value: String?, isHidden: Bool) {
            self.name = name
            self.value = value
            self.isHidden = isHidden
        }
    }

    /// Values this save retires, in the order they are added to the history (each one goes
    /// in front, so the last returned ends up first). `oldPassword` is nil for non-logins.
    static func retired(oldPassword: String?, newPassword: String?, isLogin: Bool,
                        oldFields: [Field], newFields: [Field]) -> [Retired] {
        var retired: [Retired] = []
        if isLogin, let oldPassword, !oldPassword.isEmpty, oldPassword != (newPassword ?? "") {
            retired.append(Retired(kind: .password, value: oldPassword))
        }
        // Compared by name and value, not position: adding or removing a field shifts the
        // ones after it without changing them.
        let kept = Set(newFields.map { [$0.name, $0.value ?? ""] })
        for field in oldFields where field.isHidden {
            guard let value = field.value, !value.isEmpty, !kept.contains([field.name, value]) else { continue }
            retired.append(Retired(kind: .hiddenField(name: field.name), value: field.name + ": " + value))
        }
        return retired
    }

    /// Puts `added` in front of `existing` (the last added first) and keeps `maximumEntries`.
    static func prepend<Entry>(_ added: [Entry], to existing: [Entry]) -> [Entry] {
        Array((added.reversed() + existing).prefix(maximumEntries))
    }
}
