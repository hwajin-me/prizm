import XCTest
@testable import VaultPass

/// Settings > General > Safari: stored values, defaults, and the row icon fallback chain.
final class SafariDisplayPreferencesTests: XCTestCase {
    func testDefaultsFollowTheAppAndShowWebsiteIcons() {
        let defaults = SafariDisplayPreferences.load(from: nil)
        XCTAssertNil(defaults.appearance, "follows the app's appearance")
        XCTAssertNil(defaults.textSize, "follows the app's interface size")
        XCTAssertEqual(defaults.fontDesign, .system)
        XCTAssertTrue(defaults.showIcons)
        XCTAssertEqual(defaults.iconSource, .favicon)
        XCTAssertEqual(defaults.iconFallback, .monogram)
        XCTAssertEqual(SafariDisplayPreferences.load(from: AppDefaults.ephemeral()), defaults, "nothing saved yet")
    }

    func testSaveAndLoadRoundTrip() {
        let store = AppDefaults.ephemeral()
        let chosen = SafariDisplayPreferences(appearance: .dark, textSize: .extraLarge, fontDesign: .monospaced,
                                              showIcons: false, iconSource: .monogram, iconFallback: .type)
        chosen.save(to: store)
        XCTAssertEqual(SafariDisplayPreferences.load(from: store), chosen)
        XCTAssertEqual(store.string(forKey: SafariDisplayPreferences.Key.textSize), "extraLarge")
    }

    func testFollowingTheAppStoresNoValue() {
        let store = AppDefaults.ephemeral()
        SafariDisplayPreferences(appearance: .light, textSize: .small).save(to: store)
        SafariDisplayPreferences().save(to: store)
        XCTAssertNil(store.object(forKey: SafariDisplayPreferences.Key.appearance))
        XCTAssertNil(store.object(forKey: SafariDisplayPreferences.Key.textSize))
        XCTAssertEqual(SafariDisplayPreferences.load(from: store), SafariDisplayPreferences())
    }

    func testUnknownValuesFallBackToDefaults() {
        let store = AppDefaults.ephemeral()
        store.set("sepia", forKey: SafariDisplayPreferences.Key.appearance)
        store.set("gigantic", forKey: SafariDisplayPreferences.Key.textSize)
        store.set("serif", forKey: SafariDisplayPreferences.Key.fontDesign)
        store.set("yes", forKey: SafariDisplayPreferences.Key.showIcons)
        store.set("photos", forKey: SafariDisplayPreferences.Key.iconSource)
        store.set("blank", forKey: SafariDisplayPreferences.Key.iconFallback)
        XCTAssertEqual(SafariDisplayPreferences.load(from: store), SafariDisplayPreferences())
    }

    func testTextSizesShareTheAppsInterfaceSizeValues() {
        for size in SafariDisplayPreferences.TextSize.allCases {
            XCTAssertNotNil(InterfaceSize(rawValue: size.rawValue), size.rawValue)
        }
        XCTAssertEqual(SafariDisplayPreferences.TextSize.allCases.count, InterfaceSize.allCases.count)
    }

    func testEffectiveValuesPreferSafarisOwnChoice() {
        let follow = SafariDisplayPreferences()
        XCTAssertEqual(follow.effectiveAppearance(appColorScheme: "dark"), .dark)
        XCTAssertEqual(follow.effectiveAppearance(appColorScheme: nil), .system)
        XCTAssertEqual(follow.effectiveTextSize(appInterfaceSize: "large"), .large)
        XCTAssertEqual(follow.effectiveTextSize(appInterfaceSize: "odd"), .standard)
        let own = SafariDisplayPreferences(appearance: .light, textSize: .small)
        XCTAssertEqual(own.effectiveAppearance(appColorScheme: "dark"), .light)
        XCTAssertEqual(own.effectiveTextSize(appInterfaceSize: "large"), .small)
    }

    // MARK: - Icon fallback chain

    private func choice(_ preferences: SafariDisplayPreferences, custom: Bool = false, favicon: Bool = false,
                        kind: SafariFillKind = .login) -> SafariRowIconChoice {
        SafariRowIconChoice.resolve(preferences, kind: kind, title: "Shop", hasCustomIcon: custom, hasFavicon: favicon)
    }

    func testIconsOffShowNothing() {
        XCTAssertEqual(choice(.init(showIcons: false), custom: true, favicon: true), .none)
    }

    func testWebsiteIconsPreferTheCustomIconThenTheFavicon() {
        let website = SafariDisplayPreferences(iconSource: .favicon)
        XCTAssertEqual(choice(website, custom: true, favicon: true), .customIcon)
        XCTAssertEqual(choice(website, favicon: true), .favicon)
        XCTAssertEqual(choice(website), SafariRowIconChoice.letterTile("Shop"))
        XCTAssertEqual(choice(.init(iconSource: .favicon, iconFallback: .type), kind: .card), .symbol("creditcard"))
    }

    func testTypeAndMonogramSourcesNeverShowArtwork() {
        XCTAssertEqual(choice(.init(iconSource: .type), custom: true, favicon: true), .symbol("key"))
        XCTAssertEqual(choice(.init(iconSource: .monogram), custom: true, favicon: true), SafariRowIconChoice.letterTile("Shop"))
    }

    func testTypeSymbols() {
        XCTAssertEqual(SafariRowIconChoice.symbol(for: .login), "key")
        XCTAssertEqual(SafariRowIconChoice.symbol(for: .card), "creditcard")
        XCTAssertEqual(SafariRowIconChoice.symbol(for: .identity), "person")
        XCTAssertEqual(SafariRowIconChoice.symbol(for: .passport), "person.text.rectangle")
    }

    func testMonogramMatchesTheAppsList() {
        for name in ["Shop", "  github", "42 Bank", "😀 Party", "", "Ünïcode"] {
            let app = Monogram(name: name)
            XCTAssertEqual(SafariRowIconChoice.letterTile(name), .monogram(letter: app.letter, tint: app.tint), name)
        }
        XCTAssertEqual(SafariRowIconChoice.monogramPaletteCount, Monogram.paletteCount)
    }

    // MARK: - Inline menu rows

    private let png = Data([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 1, 2, 3, 4])

    func testInlineRowsSendDataURLsOnly() {
        let fields = SafariRowIconChoice.inlineFields(.init(), kind: .login, title: "Shop", customIcon: nil, favicon: png)
        XCTAssertEqual(fields["icon"], "data:image/png;base64," + png.base64EncodedString())
        XCTAssertNil(fields["monogram"])
        XCTAssertFalse(fields.values.contains { $0.hasPrefix("http") })
    }

    func testInlineRowsFallBackWhenTheIconIsUnusable() {
        let html = Data("<html>".utf8)
        let huge = png + Data(repeating: 0, count: SafariRowIconChoice.maxInlineIconLength)
        for favicon in [nil, html, huge] {
            let fields = SafariRowIconChoice.inlineFields(.init(), kind: .login, title: "Shop", customIcon: nil, favicon: favicon)
            XCTAssertNil(fields["icon"])
            XCTAssertEqual(fields["monogram"], "S")
            XCTAssertTrue(fields["color"]?.hasPrefix("#") == true)
        }
        let typeFallback = SafariRowIconChoice.inlineFields(.init(iconFallback: .type), kind: .login, title: "Shop", customIcon: nil, favicon: nil)
        XCTAssertTrue(typeFallback.isEmpty, "a type symbol has no page form")
        XCTAssertTrue(SafariRowIconChoice.inlineFields(.init(showIcons: false), kind: .login, title: "Shop",
                                                       customIcon: png, favicon: png).isEmpty)
    }

    func testInlineRowsPreferTheCustomIcon() {
        let jpeg = Data([0xFF, 0xD8, 0xFF, 0xE0, 0, 0x10])
        let fields = SafariRowIconChoice.inlineFields(.init(), kind: .login, title: "Shop", customIcon: jpeg, favicon: png)
        XCTAssertEqual(fields["icon"], "data:image/jpeg;base64," + jpeg.base64EncodedString())
    }

    func testInlineMonogramColorsMatchThePalette() {
        XCTAssertEqual(SafariRowIconChoice.monogramHex.count, SafariRowIconChoice.monogramPaletteCount)
        XCTAssertNotNil(SafariRowIconChoice.dataURL(Data("GIF89a".utf8)))
        XCTAssertNotNil(SafariRowIconChoice.dataURL(Data("RIFF\0\0\0\0WEBPVP8 ".utf8)))
    }
}
