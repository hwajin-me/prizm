import Foundation

/// "Show Prizm in form fields": whether the Safari extension puts Prizm's icon and menu in
/// focused sign-in, card and address fields. One option value in the App Group the app and
/// its extensions share (`SharedPreferences`), so the extension reads what the app's settings
/// wrote. On unless the user turned it off.
nonisolated enum SafariInlineMenuPreference {
    static let key = "safari.inlineMenu"

    static func isEnabled(in store: UserDefaults? = SharedPreferences.store) -> Bool {
        // Absent (never changed) or unreadable means the default, on.
        store?.object(forKey: key) as? Bool ?? true
    }

    static func setEnabled(_ enabled: Bool, in store: UserDefaults? = SharedPreferences.store) {
        store?.set(enabled, forKey: key)
    }
}
