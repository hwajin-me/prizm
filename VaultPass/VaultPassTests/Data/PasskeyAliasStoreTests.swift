import XCTest
@testable import VaultPass

final class PasskeyAliasStoreTests: XCTestCase {
    func testCapacityRejectsNewEntryButAllowsRemoval() throws {
        var settings = AppSettings()
        for index in 0..<PasskeyAlias.limit {
            try PasskeyAliasStore.set("Name", credentialID: Data("id-\(index)".utf8), in: &settings)
        }
        XCTAssertThrowsError(try PasskeyAliasStore.set("Name", credentialID: Data("extra".utf8), in: &settings))
        try PasskeyAliasStore.set("", credentialID: Data("id-0".utf8), in: &settings)
        XCTAssertLessThan(try JSONEncoder().encode(settings).count, 200_000)
    }
    func testTolerantDecodeAndAppearanceRoundTrip() throws {
        var settings = AppSettings()
        settings.detailCardStyle = "tinted"
        settings.detailCardAccent = "purple"
        let data = try JSONEncoder().encode(settings)
        XCTAssertEqual(try JSONDecoder().decode(AppSettings.self, from: data), settings)
        var payload = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        payload["passkeyAliases"] = [String(repeating: "a", count: 64): ["bad": true]]
        let decoded = try JSONDecoder().decode(AppSettings.self, from: JSONSerialization.data(withJSONObject: payload))
        XCTAssertTrue(decoded.passkeyAliases.isEmpty)
        XCTAssertEqual(decoded.detailCardStyle, "tinted")
    }
    func testHashAndSettingsRoundTrip() throws {
        XCTAssertEqual(PasskeyAliasStore.key(Data("abc".utf8)), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        var settings = AppSettings()
        try PasskeyAliasStore.set(" Work ", credentialID: Data([1]), in: &settings)
        XCTAssertEqual(try JSONDecoder().decode(AppSettings.self, from: JSONEncoder().encode(settings)), settings)
        try PasskeyAliasStore.set("", credentialID: Data([1]), in: &settings)
        XCTAssertNil(settings.passkeyAliases[PasskeyAliasStore.key(Data([1]))]?.value)
        XCTAssertEqual(settings.passkeyAliases.count, 1)
        XCTAssertTrue(try JSONDecoder().decode(AppSettings.self, from: Data("{}".utf8)).passkeyAliases.isEmpty)
    }
    func testRemovalMarkersNeverUseUpTheCapacity() throws {
        var settings = AppSettings()
        for index in 0..<PasskeyAlias.limit {
            let id = Data("id-\(index)".utf8)
            try PasskeyAliasStore.set("Name", credentialID: id, in: &settings)
            try PasskeyAliasStore.set("", credentialID: id, in: &settings)
        }
        let extra = Data("extra".utf8)
        try PasskeyAliasStore.set("Work", credentialID: extra, in: &settings)
        XCTAssertEqual(settings.passkeyAliases[PasskeyAliasStore.key(extra)]?.value, "Work")
        XCTAssertLessThanOrEqual(settings.passkeyAliases.count, PasskeyAlias.limit * 2)
    }
}
