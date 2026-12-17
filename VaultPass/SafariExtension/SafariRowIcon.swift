import Foundation
import SwiftUI

/// What a popover row shows in front of its name (Settings > General > Safari > Show item icons).
nonisolated enum SafariRowIconChoice: Equatable, Sendable {
    /// Icons are off: the row is text only and compact.
    case none
    /// The item's own uploaded or attachment icon.
    case customIcon
    /// The website icon VaultPass already holds for the item.
    case favicon
    case symbol(String)
    case monogram(letter: String, tint: Int)

    /// "Website icons" tries the item's own icon, then its website icon, then the chosen
    /// fallback; "Type icons" and "Monogram" never show artwork. Only images already held are
    /// considered: the extension never fetches an icon.
    static func resolve(_ preferences: SafariDisplayPreferences, kind: SafariFillKind, title: String,
                        hasCustomIcon: Bool, hasFavicon: Bool) -> Self {
        guard preferences.showIcons else { return .none }
        let fallback: Self = preferences.iconFallback == .type ? .symbol(symbol(for: kind)) : letterTile(title)
        switch preferences.iconSource {
        case .type:
            return .symbol(symbol(for: kind))
        case .monogram:
            return letterTile(title)
        case .favicon:
            if hasCustomIcon { return .customIcon }
            if hasFavicon { return .favicon }
            return fallback
        }
    }

    /// The SF Symbol for an item type, as the app's sidebar names the types.
    static func symbol(for kind: SafariFillKind) -> String {
        switch kind {
        case .login: "key"
        case .otp: "number"
        case .card: "creditcard"
        case .identity: "person"
        case .passport, .license, .ssn, .krResident, .jpMyNumber, .jpResidence: "person.text.rectangle"
        }
    }

    /// The same letter and color as the app's list (`Monogram`): first letter or digit,
    /// uppercased, "#" otherwise; the color from a stable sum of the name, not `hashValue`,
    /// which changes per launch.
    static func letterTile(_ name: String) -> Self {
        let first = name.trimmingCharacters(in: .whitespacesAndNewlines).first
        let letter = first.map { $0.isLetter || $0.isNumber ? String($0).uppercased() : "#" } ?? "#"
        let tint = name.unicodeScalars.reduce(0) { ($0 &+ Int($1.value)) % 9_973 } % monogramPaletteCount
        return .monogram(letter: letter, tint: tint)
    }

    static let monogramPaletteCount = 8
    /// The monogram colors for the page's inline menu, in the order of the popover's and the
    /// app's palette (blue, indigo, purple, pink, red, orange, green, teal: the system colors).
    static let monogramHex = ["#007AFF", "#5856D6", "#AF52DE", "#FF2D55", "#FF3B30", "#FF9500", "#34C759", "#30B0C7"]
    /// The page script accepts data: URLs up to this many characters.
    static let maxInlineIconLength = 16 * 1024

    /// The fields of an inline-menu row (`SafariPopoverModel.Dependencies.inlineRowFields`)
    /// under the same settings and fallback chain as the popover. An icon is sent only as a
    /// data: URL of a PNG, JPEG, GIF or WebP image that fits the page's limit; anything else
    /// counts as missing, so the fallback applies. Never a web address. A type symbol has no
    /// page form, so it sends nothing and the page shows its own default.
    static func inlineFields(_ preferences: SafariDisplayPreferences, kind: SafariFillKind, title: String,
                             customIcon: Data?, favicon: Data?) -> [String: String] {
        let custom = customIcon.flatMap(dataURL), site = favicon.flatMap(dataURL)
        switch resolve(preferences, kind: kind, title: title, hasCustomIcon: custom != nil, hasFavicon: site != nil) {
        case .customIcon: return custom.map { ["icon": $0] } ?? [:]
        case .favicon: return site.map { ["icon": $0] } ?? [:]
        case .monogram(let letter, let tint): return ["monogram": letter, "color": monogramHex[tint % monogramHex.count]]
        case .symbol, .none: return [:]
        }
    }

    /// A data: URL for image bytes whose format is known from their signature; nil otherwise.
    static func dataURL(_ data: Data) -> String? {
        let bytes = [UInt8](data.prefix(12))
        let type: String
        if bytes.starts(with: [0x89, 0x50, 0x4E, 0x47]) { type = "image/png" }
        else if bytes.starts(with: [0xFF, 0xD8, 0xFF]) { type = "image/jpeg" }
        else if bytes.starts(with: Array("GIF8".utf8)) { type = "image/gif" }
        else if bytes.count >= 12, bytes.starts(with: Array("RIFF".utf8)), Array(bytes[8..<12]) == Array("WEBP".utf8) { type = "image/webp" }
        else { return nil }
        let url = "data:\(type);base64," + data.base64EncodedString()
        return url.utf8.count <= maxInlineIconLength ? url : nil
    }
}

extension SafariDisplayPreferences.FontDesign {
    /// The SwiftUI design of item names (popover rows, and the preview in Settings).
    var design: Font.Design {
        switch self {
        case .system: .default
        case .rounded: .rounded
        case .monospaced: .monospaced
        }
    }
}
