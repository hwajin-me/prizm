import XCTest
import CoreImage
@testable import VaultPass

final class ItemTemplateTests: XCTestCase {
    func testLegacyTemplateFieldsRemainReadable() {
        for template in ItemTemplate.allCases {
            guard let field = template.fields.first else { continue }
            let name = LegacyNames.field(template.prefix + field.key)
            let fields = [CustomField(name: name, value: "legacy", type: .text, linkedId: nil)]
            XCTAssertEqual(template.value(field.key, in: fields), "legacy")
            XCTAssertTrue(template.hides(name))
            XCTAssertFalse(template.serialize([:], preserving: fields).contains { $0.name == name })
        }
    }

    @MainActor
    func testQRImageDecodesPayload() throws {
        let payload = ItemTemplate.wifiPayload(ssid: "Home", password: "a;b", security: "WPA2", hidden: true)
        let image = try XCTUnwrap(WiFiQRCode.image(payload: payload))
        let data = try XCTUnwrap(image.tiffRepresentation)
        let ciImage = try XCTUnwrap(CIImage(data: data))
        let detector = try XCTUnwrap(CIDetector(ofType: CIDetectorTypeQRCode, context: CIContext(), options: [CIDetectorAccuracy: CIDetectorAccuracyHigh]))
        XCTAssertEqual((detector.features(in: ciImage).first as? CIQRCodeFeature)?.messageString, payload)
    }
    func testSensitiveFieldsAreHidden() {
        let expected: [(ItemTemplate, [String])] = [(.bankAccount, ["accountNumber", "iban", "pin"]),
            (.router, ["adminPassword", "wifiPassword", "storagePassword"]), (.apiCredential, ["key", "clientSecret"])]
        for (template, keys) in expected {
            let fields = template.serialize(Dictionary(uniqueKeysWithValues: keys.map { ($0, "secret") }))
            for key in keys {
                XCTAssertEqual(fields.first { $0.name == template.prefix + key }?.type, .hidden)
                XCTAssertTrue(template.hides(template.prefix + key))
            }
        }
    }
    func testBankIBAN() {
        XCTAssertTrue(ItemTemplate.isValidIBAN("GB82 WEST 1234 5698 7654 32"))
        XCTAssertTrue(ItemTemplate.isValidIBAN("DE89370400440532013000"))
        XCTAssertFalse(ItemTemplate.isValidIBAN("GB83WEST12345698765432"))
        XCTAssertFalse(ItemTemplate.isValidIBAN(""))
        XCTAssertEqual(ItemTemplate.formattedIBAN("DE89370400440532013000"), "DE89 3704 0044 0532 0130 00")
    }
    func testWiFiPayload() {
        XCTAssertEqual(ItemTemplate.wifiPayload(ssid: "a;\\b,:\"", password: "p;", security: "WPA3", hidden: true),
                       "WIFI:T:SAE;S:a\\;\\\\b\\,\\:\\\";P:p\\;;H:true;;")
        XCTAssertEqual(ItemTemplate.wifiPayload(ssid: "Guest", password: "ignored", security: "None", hidden: false), "WIFI:T:nopass;S:Guest;P:;;")
        XCTAssertEqual(ItemTemplate.wifiPayload(ssid: "Old", password: "key", security: "WEP", hidden: false), "WIFI:T:WEP;S:Old;P:key;;")
    }
    func testCreatableFactories() {
        for template in ItemTemplate.allCreatable {
            XCTAssertFalse(template.symbol.isEmpty)
            XCTAssertEqual(VaultItem(DraftVaultItem.blank(template: template)).template, template)
        }
    }
    func testTemplateFactoriesAndLicenseSubtitle() {
        var draft = DraftVaultItem.blank(template: .softwareLicense)
        guard case .secureNote(var note) = draft.content else { return XCTFail("Expected Secure Note") }
        note.customFields = ItemTemplate.softwareLicense.serialize(["version": "2.0"]).map(DraftCustomField.init)
        draft.content = .secureNote(note)
        XCTAssertEqual(VaultItem(draft).richSubtitle, "2.0")
        XCTAssertEqual(VaultItem(draft).template, .softwareLicense)
        XCTAssertEqual(VaultItem(DraftVaultItem.blank(template: .passport)).template, .passport)
    }
    func testRoundTripAndTypedFields() {
        for template in ItemTemplate.allCases {
            let values = Dictionary(uniqueKeysWithValues: template.fields.map { ($0.key, $0.date ? "2030-01-02" : "value") })
            let fields = template.serialize(values)
            XCTAssertEqual(ItemTemplate.parse(fields), template)
            for field in template.fields {
                XCTAssertEqual(template.value(field.key, in: fields), values[field.key])
                XCTAssertTrue(template.hides(template.prefix + field.key))
                XCTAssertEqual(fields.first { $0.name == template.prefix + field.key }?.type, field.hidden ? .hidden : .text)
            }
            XCTAssertEqual(template.serialize(values, preserving: fields), fields)
        }
    }
    func testUnknownTemplateDegradesToCustomFields() {
        let fields = [CustomField(name: "vaultpass:template", value: "future", type: .text, linkedId: nil)]
        XCTAssertNil(ItemTemplate.parse(fields))
        XCTAssertFalse(fields[0].isItemMetadata)
        XCTAssertFalse(ItemTemplate.passport.hides("vaultpass:passport.future"))
    }
    func testDateOnlyDisplayInNegativeOffsetZone() throws {
        let zone = try XCTUnwrap(TimeZone(secondsFromGMT: -8 * 3600))
        let originalZone = NSTimeZone.default
        NSTimeZone.default = zone
        defer { NSTimeZone.default = originalZone }
        let date = try XCTUnwrap(ItemTemplate.date("2026-01-02"))
        XCTAssertEqual(ItemTemplate.formattedDate("2026-01-02", locale: Locale(identifier: "en_US")), "Jan 2, 2026")
        XCTAssertEqual(ItemTemplate.isoDate(date), "2026-01-02")
    }
    func testStrictDatesAndExpiryBoundary() throws {
        XCTAssertNil(ItemTemplate.date("2026-02-30"))
        XCTAssertNil(ItemTemplate.date("01/02/2026"))
        XCTAssertNotNil(ItemTemplate.date("2028-02-29"))
        let now = try XCTUnwrap(ItemTemplate.date("2026-01-01"))
        XCTAssertTrue(ItemTemplate.passport.expiresSoon(in: ItemTemplate.passport.serialize(["expiry": "2026-06-30"]), now: now))
        XCTAssertFalse(ItemTemplate.passport.expiresSoon(in: ItemTemplate.passport.serialize(["expiry": "2026-07-01"]), now: now))
        XCTAssertTrue(ItemTemplate.passport.expiresSoon(in: ItemTemplate.passport.serialize(["expiry": "2025-01-01"]), now: now))
    }
    func testTemplateKindsAndPartialUpdatePreserveStoredValues() {
        XCTAssertTrue(ItemTemplate.person.fields.isEmpty, "Person uses the native identity fields")
        for template in ItemTemplate.allCases where template != .person {
            XCTAssertFalse(template.fields.isEmpty)
            let original = template.serialize(Dictionary(uniqueKeysWithValues: template.fields.map { ($0.key, "stored") }))
            let result = template.serialize([:], preserving: original)
            XCTAssertEqual(result, original)
            for field in template.fields where field.hidden { XCTAssertEqual(field.kind, .masked) }
            for field in template.fields where field.date { XCTAssertEqual(field.kind, .date) }
        }
        XCTAssertEqual(ItemTemplate.Field(key: "plain", label: "Plain").kind, .text)
    }

    func testWiFiSecurityAndEscaping() {
        for security in ["WPA", "WPA2", "WPA/WPA2"] {
            XCTAssertEqual(ItemTemplate.wifiPayload(ssid: "a", password: "", security: security, hidden: true), "WIFI:T:WPA;S:a;P:;H:true;;")
        }
        XCTAssertEqual(ItemTemplate.wifiPayload(ssid: "a", password: "", security: "WPA3", hidden: false), "WIFI:T:SAE;S:a;P:;;")
        XCTAssertEqual(ItemTemplate.wifiPayload(ssid: "a", password: "ignored", security: "open", hidden: false), "WIFI:T:nopass;S:a;P:;;")
        let escaped = ItemTemplate.wifiPayload(ssid: "a;b,c:d", password: "p;q", security: "WEP", hidden: true)
        XCTAssertEqual(escaped, #"WIFI:T:WEP;S:a\;b\,c\:d;P:p\;q;H:true;;"#)
    }
}
