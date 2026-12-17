import XCTest
@testable import VaultPass

@MainActor
final class CipherMapperDataFixTests: XCTestCase {
    private let keys = CryptoKeys(encryptionKey: Data(repeating: 1, count: 32),
                                  macKey: Data(repeating: 2, count: 32))

    private func fixture() throws -> RawCipher {
        let item = VaultItem(id: "data-fixes", name: "Fixture", isFavorite: false,
                             isDeleted: false, creationDate: Date(), revisionDate: Date(),
                             content: .secureNote(SecureNoteContent(notes: nil, customFields: [
                                CustomField(name: "First", value: "one", type: .text, linkedId: nil),
                                CustomField(name: "Second", value: "two", type: .text, linkedId: nil)
                             ])))
        let raw = try CipherMapper().toRawCipher(DraftVaultItem(item), encryptedWith: keys)
        var json = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(raw)) as? [String: Any])
        var fields = try XCTUnwrap(json["fields"] as? [[String: Any]])
        fields[0]["future"] = "first"
        fields[1]["future"] = "second"
        json["fields"] = fields
        return try JSONDecoder().decode(RawCipher.self, from: JSONSerialization.data(withJSONObject: json))
    }

    private func checkFields(_ edit: (inout DraftSecureNoteContent) -> Void,
                             expected: [String]) throws {
        let raw = try fixture()
        var draft = DraftVaultItem(try CipherMapper().map(raw: raw, keys: keys).item)
        guard case .secureNote(var content) = draft.content else { return XCTFail("Expected note") }
        edit(&content)
        draft.content = .secureNote(content)
        let result = try CipherMapper().toRawCipher(draft, encryptedWith: keys)
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(result)) as? [String: Any])
        let fields = try XCTUnwrap(json["fields"] as? [[String: Any]])
        XCTAssertEqual(fields.compactMap { $0["future"] as? String }, expected)
        XCTAssertEqual(fields.count, expected.count)
    }

    func testEditedFieldPreservesUnknownKeys() throws {
        try checkFields({ $0.customFields[0].name = "Renamed"; $0.customFields[0].value = "edited" },
                        expected: ["first", "second"])
    }

    func testDeletingEarlierFieldPreservesSurvivorUnknownKeys() throws {
        try checkFields({ $0.customFields.removeFirst() }, expected: ["second"])
    }

    func testReorderingFieldsPreservesTheirOwnUnknownKeys() throws {
        try checkFields({ $0.customFields.swapAt(0, 1) }, expected: ["second", "first"])
    }

    func testCreationAndRevisionDatesAcceptBothISO8601Formats() throws {
        for (stamp, expected) in [("2025-01-02T03:04:05Z", 1_735_787_045.0),
                                  ("2025-01-02T03:04:05.123Z", 1_735_787_045.123)] {
            var json = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(fixture())) as? [String: Any])
            json["creationDate"] = stamp
            json["revisionDate"] = stamp
            let raw = try JSONDecoder().decode(RawCipher.self, from: JSONSerialization.data(withJSONObject: json))
            let item = try CipherMapper().map(raw: raw, keys: keys).item
            XCTAssertEqual(item.creationDate.timeIntervalSince1970, expected, accuracy: 0.001)
            XCTAssertEqual(item.revisionDate.timeIntervalSince1970, expected, accuracy: 0.001)
        }
    }
}
