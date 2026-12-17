import Foundation

/// How the Safari popover (and the page's inline menu) looks: Settings > General > Safari. The
/// app writes these to the App Group (`SharedPreferences`) and the extension reads them each
/// time the popover opens. Absent or unknown values mean the defaults, so an extension older
/// or newer than the app never fails on them.
nonisolated struct SafariDisplayPreferences: Equatable, Sendable {
    /// A separate light or dark choice for Safari; "system" follows macOS.
    nonisolated enum Appearance: String, CaseIterable, Identifiable, Sendable {
        case system, light, dark
        var id: Self { self }
        var title: String {
            switch self {
            case .system: "System"
            case .light: "Light"
            case .dark: "Dark"
            }
        }
    }

    /// Raw values are those of the app's interface size (`InterfaceSize`), so either can be
    /// read as the other.
    nonisolated enum TextSize: String, CaseIterable, Identifiable, Sendable {
        case small, standard = "default", large, extraLarge
        var id: Self { self }
        var title: String {
            switch self {
            case .small: "Small"
            case .standard: "Default"
            case .large: "Large"
            case .extraLarge: "Extra Large"
            }
        }
    }

    /// The typeface design of item names in the list.
    nonisolated enum FontDesign: String, CaseIterable, Identifiable, Sendable {
        case system, rounded, monospaced
        var id: Self { self }
        var title: String {
            switch self {
            case .system: "System"
            case .rounded: "Rounded"
            case .monospaced: "Monospaced"
            }
        }
    }

    nonisolated enum IconSource: String, CaseIterable, Identifiable, Sendable {
        /// The item's own icon, else its website's icon, as VaultPass already holds them.
        case favicon
        /// An SF Symbol for the item type.
        case type
        /// A colored letter tile, as in the app's list.
        case monogram
        var id: Self { self }
        var title: String {
            switch self {
            case .favicon: "Website icons"
            case .type: "Type icons"
            case .monogram: "Monogram"
            }
        }
    }

    /// What "Website icons" shows for an item without one.
    nonisolated enum IconFallback: String, CaseIterable, Identifiable, Sendable {
        case monogram, type
        var id: Self { self }
        var title: String {
            switch self {
            case .monogram: "Monogram"
            case .type: "Type symbol"
            }
        }
    }

    nonisolated enum Key {
        static let appearance = "safari.display.appearance"
        static let textSize = "safari.display.textSize"
        static let fontDesign = "safari.display.fontDesign"
        static let showIcons = "safari.display.showIcons"
        static let iconSource = "safari.display.iconSource"
        static let iconFallback = "safari.display.iconFallback"
        static let all = [appearance, textSize, fontDesign, showIcons, iconSource, iconFallback]
    }

    /// Nil: follow the app's Settings > Appearance.
    var appearance: Appearance?
    /// Nil: the app's interface size.
    var textSize: TextSize?
    var fontDesign: FontDesign
    var showIcons: Bool
    var iconSource: IconSource
    var iconFallback: IconFallback

    init(appearance: Appearance? = nil, textSize: TextSize? = nil, fontDesign: FontDesign = .system,
         showIcons: Bool = true, iconSource: IconSource = .favicon, iconFallback: IconFallback = .monogram) {
        self.appearance = appearance
        self.textSize = textSize
        self.fontDesign = fontDesign
        self.showIcons = showIcons
        self.iconSource = iconSource
        self.iconFallback = iconFallback
    }

    static func load(from store: UserDefaults? = SharedPreferences.store) -> Self {
        guard let store else { return Self() }
        let defaults = Self()
        return Self(appearance: store.string(forKey: Key.appearance).flatMap(Appearance.init(rawValue:)),
                    textSize: store.string(forKey: Key.textSize).flatMap(TextSize.init(rawValue:)),
                    fontDesign: store.string(forKey: Key.fontDesign).flatMap(FontDesign.init(rawValue:)) ?? defaults.fontDesign,
                    showIcons: store.object(forKey: Key.showIcons) as? Bool ?? defaults.showIcons,
                    iconSource: store.string(forKey: Key.iconSource).flatMap(IconSource.init(rawValue:)) ?? defaults.iconSource,
                    iconFallback: store.string(forKey: Key.iconFallback).flatMap(IconFallback.init(rawValue:)) ?? defaults.iconFallback)
    }

    /// "Follow the app" is stored as no value, so a later default in the app reaches Safari too.
    func save(to store: UserDefaults? = SharedPreferences.store) {
        guard let store else { return }
        if let appearance { store.set(appearance.rawValue, forKey: Key.appearance) } else { store.removeObject(forKey: Key.appearance) }
        if let textSize { store.set(textSize.rawValue, forKey: Key.textSize) } else { store.removeObject(forKey: Key.textSize) }
        store.set(fontDesign.rawValue, forKey: Key.fontDesign)
        store.set(showIcons, forKey: Key.showIcons)
        store.set(iconSource.rawValue, forKey: Key.iconSource)
        store.set(iconFallback.rawValue, forKey: Key.iconFallback)
    }

    /// The light or dark choice in effect: Safari's own, else the app's published one
    /// ("system", "light" or "dark"; anything else is "system").
    func effectiveAppearance(appColorScheme: String?) -> Appearance {
        appearance ?? appColorScheme.flatMap(Appearance.init(rawValue:)) ?? .system
    }

    /// The text size in effect: Safari's own, else the app's published interface size.
    func effectiveTextSize(appInterfaceSize: String?) -> TextSize {
        textSize ?? appInterfaceSize.flatMap(TextSize.init(rawValue:)) ?? .standard
    }
}
