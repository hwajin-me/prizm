import XCTest
@testable import VaultPass

/// Round-trip tests for `CipherMapper.toRawCipher(_:encryptedWith:)`.
///
/// Each test converts a `VaultItem` → `DraftVaultItem` → `RawCipher` (via reverse mapper)
/// → `VaultItem` (via forward mapper) and verifies the final item equals the original.
/// This validates that no field is dropped or corrupted by the encrypt/decrypt cycle.
@MainActor
final class CipherMapperReverseTests: XCTestCase {

    private var sut: CipherMapper!
    private var keys: CryptoKeys!
    private let baseDate = Date(timeIntervalSince1970: 1_700_000_000)

    override func setUp() async throws {
        try await super.setUp()
        sut = CipherMapper()
        keys = CryptoKeys(
            encryptionKey: Data(repeating: 0xDE, count: 32),
            macKey:        Data(repeating: 0xAD, count: 32)
        )
    }

    func testAbsentLoginFieldsAreNeverEncrypted() throws {
        for username in [String?.none, ""] {
            for password in [String?.none, ""] {
                let item = makeItem(content: .login(LoginContent(username: username, password: password,
                    uris: [LoginURI(uri: "", matchType: nil)], totp: nil, notes: nil, customFields: [])))
                let raw = try sut.toRawCipher(DraftVaultItem(item), encryptedWith: keys)
                XCTAssertNil(raw.login?.username)
                XCTAssertNil(raw.login?.password)
                XCTAssertTrue(raw.login?.uris?.isEmpty ?? true)
                let decoded = try sut.map(raw: raw, keys: keys).item
                guard case .login(let login) = decoded.content else { return XCTFail("Expected login") }
                XCTAssertNil(login.username)
                XCTAssertNil(login.password)
                XCTAssertTrue(login.uris.isEmpty)
            }
        }
    }

    func testPasswordChangeRetainsHistoryAndRevision() throws {
        let item = makeItem(content: .login(LoginContent(username: nil, password: "old", uris: [], totp: nil, notes: nil, customFields: [])))
        let initial = try sut.toRawCipher(DraftVaultItem(item), encryptedWith: keys)
        let mapped = try sut.map(raw: initial, keys: keys).item
        var draft = DraftVaultItem(mapped)
        guard case .login(var login) = draft.content else { return XCTFail("Expected login") }
        login.password = "new"
        draft.content = .login(login)
        let result = try sut.toRawCipher(draft, encryptedWith: keys)
        XCTAssertEqual(result.passwordHistory?.first?.password, initial.login?.password)
        XCTAssertNotNil(result.passwordHistory?.first?.lastUsedDate)
        XCTAssertNotNil(result.login?.passwordRevisionDate)
    }

    func testUnchangedSSHKeyPreservesEncryptedFingerprint() throws {
        let item = makeItem(content: .sshKey(SSHKeyContent(privateKey: "private", publicKey: "ssh-ed25519 YWJj", keyFingerprint: nil, notes: nil, customFields: [])))
        let initial = try sut.toRawCipher(DraftVaultItem(item), encryptedWith: keys)
        let mapped = try sut.map(raw: initial, keys: keys).item
        var draft = DraftVaultItem(mapped)
        draft.isFavorite.toggle()
        let result = try sut.toRawCipher(draft, encryptedWith: keys)
        XCTAssertEqual(result.sshKey?.keyFingerprint, initial.sshKey?.keyFingerprint)
    }

    func testUntouchedUnrepresentableCustomFieldsSurvive() throws {
        let item = makeItem(content: .secureNote(SecureNoteContent(notes: nil, customFields: [])))
        let raw = try sut.toRawCipher(DraftVaultItem(item), encryptedWith: keys)
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(raw)) as? [String: Any])
        let name = try EncString.encrypt(data: Data("field".utf8), keys: keys).toString()
        object["fields"] = [["type": 99, "name": name, "linkedId": 9999], ["type": 0]]
        object["revisionDate"] = "2026-12-16T00:00:00.1234567Z"
        let original = try JSONDecoder().decode(RawCipher.self, from: JSONSerialization.data(withJSONObject: object))
        let mapped = try sut.map(raw: original, keys: keys).item
        let result = try sut.toRawCipher(DraftVaultItem(mapped), encryptedWith: keys)
        XCTAssertEqual(result.revisionDate, original.revisionDate)
        XCTAssertEqual(result.fields?.count, 2)
        XCTAssertEqual(result.fields?.first?.type, 99)
        XCTAssertEqual(result.fields?.first?.linkedId, 9999)
        XCTAssertNil(result.fields?.last?.name)
    }

    // MARK: - Helpers

    private func roundTrip(_ item: VaultItem) throws -> VaultItem {
        let draft      = DraftVaultItem(item)
        let rawCipher  = try sut.toRawCipher(draft, encryptedWith: keys)
        return try sut.map(raw: rawCipher, keys: keys).item
    }

    private func makeItem(content: ItemContent) -> VaultItem {
        VaultItem(
            id: "id-rt",
            name: "Round Trip Item",
            isFavorite: true,
            isDeleted: false,
            creationDate: baseDate,
            revisionDate: baseDate,
            content: content
        )
    }

    // Server-owned encrypted fields must survive even when the editor cannot interpret them.
    func test_editPreservesServerFieldsAcrossAllCipherTypes() throws {
        let contents: [ItemContent] = [
            .login(LoginContent(username: nil, password: nil,
                                uris: [LoginURI(uri: "https://example.com", matchType: nil)],
                                totp: nil, notes: nil, customFields: [])),
            .secureNote(SecureNoteContent(notes: "note", customFields: [])),
            .card(CardContent(cardholderName: nil, brand: nil, number: nil,
                              expMonth: nil, expYear: nil, code: nil, notes: nil, customFields: [])),
            .identity(IdentityContent(title: nil, firstName: nil, middleName: nil, lastName: nil,
                                      address1: nil, address2: nil, address3: nil, city: nil, state: nil,
                                      postalCode: nil, country: nil, company: nil, email: nil, phone: nil,
                                      ssn: nil, username: nil, passportNumber: nil, licenseNumber: nil,
                                      notes: nil, customFields: [])),
            .sshKey(SSHKeyContent(privateKey: nil, publicKey: nil, keyFingerprint: nil,
                                  notes: nil, customFields: []))
        ]
        let itemKeys = CryptoKeys(encryptionKey: Data(repeating: 0x11, count: 32),
                                  macKey: Data(repeating: 0x22, count: 32))
        for content in contents {
            let initial = try sut.toRawCipher(DraftVaultItem(makeItem(content: content)), encryptedWith: itemKeys)
            var json = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(initial)) as? [String: Any])
            json["reprompt"] = 1
            json["passwordHistory"] = [["password": "opaque-history", "lastUsedDate": "2025-01-02T03:04:05Z"]]
            // A distinct item key proves edited fields still use the key which protects passkeys/history.
            json["key"] = try EncString.encrypt(data: itemKeys.toData(), keys: keys).toString()
            if var login = json["login"] as? [String: Any] {
                var credential: [String: Any] = [:]
                for field in ["credentialId", "keyType", "keyAlgorithm", "keyCurve", "keyValue",
                              "userHandle", "counter", "rpName", "userDisplayName", "discoverable"] {
                    credential[field] = "opaque-" + field
                }
                credential["rpId"] = try EncString.encrypt(data: Data("example.com".utf8), keys: itemKeys).toString()
                credential["userName"] = try EncString.encrypt(data: Data("alice".utf8), keys: itemKeys).toString()
                credential["creationDate"] = "2025-01-02T03:04:05Z"
                var secondCredential = credential
                secondCredential.removeValue(forKey: "userName")
                secondCredential["keyValue"] = "opaque-second-private-key"
                secondCredential["creationDate"] = "2025-01-02T03:04:05.123Z"
                login["fido2Credentials"] = [credential, secondCredential]
                login["passwordRevisionDate"] = "2025-01-02T03:04:05.123Z"
                login["autofillOnPageLoad"] = false
                var uris = try XCTUnwrap(login["uris"] as? [[String: Any]])
                uris[0]["uriChecksum"] = "opaque-checksum"
                login["uris"] = uris
                json["login"] = login
            }
            let raw = try JSONDecoder().decode(RawCipher.self, from: JSONSerialization.data(withJSONObject: json))
            let mapped = try sut.map(raw: raw, keys: keys).item
            if case .login(let login) = mapped.content {
                let summary = try XCTUnwrap(login.passkeys.first)
                XCTAssertEqual(login.passkeys.count, 2)
                XCTAssertEqual(summary.rpId, "example.com")
                XCTAssertEqual(summary.userName, "alice")
                XCTAssertNil(login.passkeys[1].userName)
                XCTAssertEqual(login.passkeys[1].creationDate?.timeIntervalSince1970,
                               1_735_787_045.123)
                XCTAssertEqual(summary.creationDate, ISO8601DateFormatter().date(from: "2025-01-02T03:04:05Z"))
            }
            // Repository projections copy content (e.g. after changing attachments or trash state).
            let projected = VaultItem(id: mapped.id, name: mapped.name, isFavorite: mapped.isFavorite,
                                      isDeleted: mapped.isDeleted, creationDate: mapped.creationDate,
                                      revisionDate: mapped.revisionDate, content: mapped.content,
                                      reprompt: mapped.reprompt)
            var draft = DraftVaultItem(projected)
            draft.name = "Edited name"
            // Use another mapper instance: preservation must travel with the edit, not a mapper cache.
            let projectedDraft = DraftVaultItem(VaultItem(draft))
            let encoded = try CipherMapper().toRawCipher(projectedDraft, encryptedWith: keys)
            let output = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(encoded)) as? [String: Any])
            for field in ["key", "reprompt", "passwordHistory"] {
                XCTAssertEqual(output[field] as? NSObject, json[field] as? NSObject, field)
            }
            if let originalLogin = json["login"] as? [String: Any] {
                let outputLogin = try XCTUnwrap(output["login"] as? [String: Any])
                for field in ["fido2Credentials", "passwordRevisionDate", "autofillOnPageLoad"] {
                    XCTAssertEqual(outputLogin[field] as? NSObject, originalLogin[field] as? NSObject, field)
                }
                let uris = try XCTUnwrap(outputLogin["uris"] as? [[String: Any]])
                XCTAssertEqual(uris[0]["uriChecksum"] as? String, "opaque-checksum")
            }
            XCTAssertEqual(try sut.map(raw: encoded, keys: keys).item.name, "Edited name")
        }
    }

    func test_uriChecksumsFollowReorderingAndClearWhenURIChanges() throws {
        let item = makeItem(content: .login(LoginContent(
            username: nil, password: nil,
            uris: [LoginURI(uri: "https://one.example", matchType: nil),
                   LoginURI(uri: "https://two.example", matchType: nil)],
            totp: nil, notes: nil, customFields: [])))
        let initial = try sut.toRawCipher(DraftVaultItem(item), encryptedWith: keys)
        var json = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(initial)) as? [String: Any])
        var login = try XCTUnwrap(json["login"] as? [String: Any])
        var uris = try XCTUnwrap(login["uris"] as? [[String: Any]])
        uris[0]["uriChecksum"] = "checksum-one"
        uris[1]["uriChecksum"] = "checksum-two"
        login["uris"] = uris
        json["login"] = login
        let raw = try JSONDecoder().decode(RawCipher.self, from: JSONSerialization.data(withJSONObject: json))
        var draft = DraftVaultItem(try sut.map(raw: raw, keys: keys).item)
        guard case .login(var edited) = draft.content else { return XCTFail("Expected login") }
        edited.uris.swapAt(0, 1)
        edited.uris[1].uri = "https://changed.example"
        draft.content = .login(edited)
        let output = try sut.toRawCipher(DraftVaultItem(VaultItem(draft)), encryptedWith: keys)
        let encoded = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(output)) as? [String: Any])
        let outputLogin = try XCTUnwrap(encoded["login"] as? [String: Any])
        let outputURIs = try XCTUnwrap(outputLogin["uris"] as? [[String: Any]])
        XCTAssertEqual(outputURIs[0]["uriChecksum"] as? String, "checksum-two")
        XCTAssertEqual(outputURIs[0]["uri"] as? String, uris[1]["uri"] as? String)
        XCTAssertNil(outputURIs[1]["uriChecksum"])
    }

    func test_secureNotePreservesServerSubtype() throws {
        let initial = try sut.toRawCipher(DraftVaultItem(makeItem(content:
            .secureNote(SecureNoteContent(notes: "note", customFields: [])))), encryptedWith: keys)
        var json = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(initial)) as? [String: Any])
        json["secureNote"] = ["type": 1]
        let raw = try JSONDecoder().decode(RawCipher.self, from: JSONSerialization.data(withJSONObject: json))
        let draft = DraftVaultItem(try sut.map(raw: raw, keys: keys).item)
        XCTAssertEqual(try sut.toRawCipher(draft, encryptedWith: keys).secureNote?.type, 1)
    }

    func test_preservedCipherCannotBeMovedToAnotherKeyContext() throws {
        let initial = try sut.toRawCipher(DraftVaultItem(makeItem(content:
            .secureNote(SecureNoteContent(notes: "note", customFields: [])))), encryptedWith: keys)
        var draft = DraftVaultItem(try sut.map(raw: initial, keys: keys).item)
        draft.organizationId = "another-organization"
        XCTAssertThrowsError(try sut.toRawCipher(draft, encryptedWith: keys)) { error in
            XCTAssertEqual(error as? CipherMapperError, .preservedCipherMismatch)
        }
    }

    func test_rejectsInvalidWrappedCipherKeyLength() throws {
        let initial = try sut.toRawCipher(DraftVaultItem(makeItem(content:
            .secureNote(SecureNoteContent(notes: "note", customFields: [])))), encryptedWith: keys)
        var json = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(initial)) as? [String: Any])
        json["key"] = try EncString.encrypt(data: Data(repeating: 1, count: 32), keys: keys).toString()
        let raw = try JSONDecoder().decode(RawCipher.self, from: JSONSerialization.data(withJSONObject: json))
        XCTAssertThrowsError(try sut.map(raw: raw, keys: keys)) { error in
            XCTAssertEqual(error as? CipherMapperError, .fieldDecryptionFailed("key"))
        }
    }

    // MARK: - Login round-trip

    func testLoginTrimsURIAndOmitsEmptyTOTP() throws {
        let item = makeItem(content: .login(LoginContent(username: nil, password: nil,
            uris: [LoginURI(uri: "  https://example.com\n", matchType: nil)],
            totp: "", notes: nil, customFields: [])))
        let raw = try sut.toRawCipher(DraftVaultItem(item), encryptedWith: keys)
        XCTAssertNil(raw.login?.totp)
        let result = try sut.map(raw: raw, keys: keys)
        guard case .login(let login) = result.item.content else { return XCTFail("Expected login") }
        XCTAssertEqual(login.uris.first?.uri, "https://example.com")
    }

    func test_reverseMapper_loginRoundTrip() throws {
        let original = makeItem(content: .login(LoginContent(
            username: "user@example.com",
            password: "s3cret!",
            uris: [
                LoginURI(uri: "https://example.com", matchType: .domain),
                LoginURI(uri: "https://other.example.com", matchType: nil)
            ],
            totp: "TOTP_SEED",
            notes: "Login notes",
            customFields: [
                CustomField(name: "api_key", value: "key123", type: .text, linkedId: nil),
                CustomField(name: "hidden_token", value: "tok", type: .hidden, linkedId: nil)
            ]
        )))

        let result = try roundTrip(original)
        XCTAssertEqual(result.name, original.name)
        guard case .login(let orig) = original.content,
              case .login(let res)  = result.content else {
            return XCTFail("Expected .login")
        }
        XCTAssertEqual(res.username, orig.username)
        XCTAssertEqual(res.password, orig.password)
        XCTAssertEqual(res.notes, orig.notes)
        XCTAssertEqual(res.uris.count, orig.uris.count)
        XCTAssertEqual(res.uris[0].uri, orig.uris[0].uri)
        XCTAssertEqual(res.uris[0].matchType, orig.uris[0].matchType)
        XCTAssertNil(res.uris[1].matchType)
        XCTAssertEqual(res.customFields.count, orig.customFields.count)
        XCTAssertEqual(res.customFields[0].value, orig.customFields[0].value)
    }

    func test_reverseMapper_loginNilFields_roundTrip() throws {
        let original = makeItem(content: .login(LoginContent(
            username: nil,
            password: nil,
            uris: [],
            totp: nil,
            notes: nil,
            customFields: []
        )))

        let result = try roundTrip(original)
        guard case .login(let res) = result.content else { return XCTFail("Expected .login") }
        XCTAssertNil(res.username)
        XCTAssertNil(res.password)
        XCTAssertTrue(res.uris.isEmpty)
    }

    // MARK: - Card round-trip

    func test_reverseMapper_cardRoundTrip() throws {
        let original = makeItem(content: .card(CardContent(
            cardholderName: "Jane Doe",
            brand: "Visa",
            number: "4111111111111111",
            expMonth: "12",
            expYear: "2028",
            code: "123",
            notes: "Card notes",
            customFields: [CustomField(name: "bank", value: "ACME", type: .text, linkedId: nil)]
        )))

        let result = try roundTrip(original)
        guard case .card(let orig) = original.content,
              case .card(let res)  = result.content else {
            return XCTFail("Expected .card")
        }
        XCTAssertEqual(res.cardholderName, orig.cardholderName)
        XCTAssertEqual(res.brand, orig.brand)
        XCTAssertEqual(res.number, orig.number)
        XCTAssertEqual(res.expMonth, orig.expMonth)
        XCTAssertEqual(res.expYear, orig.expYear)
        XCTAssertEqual(res.code, orig.code)
        XCTAssertEqual(res.notes, orig.notes)
        XCTAssertEqual(res.customFields[0].value, orig.customFields[0].value)
    }

    // MARK: - Identity round-trip

    func test_reverseMapper_identityRoundTrip() throws {
        let original = makeItem(content: .identity(IdentityContent(
            title: "Dr",
            firstName: "Alice",
            middleName: "B",
            lastName: "Smith",
            address1: "1 Main St",
            address2: "Apt 2",
            address3: nil,
            city: "Springfield",
            state: "IL",
            postalCode: "62701",
            country: "US",
            company: "ACME",
            email: "alice@acme.com",
            phone: "555-0100",
            ssn: "123-45-6789",
            username: "alice",
            passportNumber: "X1234567",
            licenseNumber: "D1234567",
            notes: "ID notes",
            customFields: []
        )))

        let result = try roundTrip(original)
        guard case .identity(let orig) = original.content,
              case .identity(let res)  = result.content else {
            return XCTFail("Expected .identity")
        }
        XCTAssertEqual(res.firstName, orig.firstName)
        XCTAssertEqual(res.lastName, orig.lastName)
        XCTAssertEqual(res.email, orig.email)
        XCTAssertEqual(res.ssn, orig.ssn)
        XCTAssertNil(res.address3)
        XCTAssertEqual(res.licenseNumber, orig.licenseNumber)
    }

    // MARK: - Secure Note round-trip

    func test_reverseMapper_secureNoteRoundTrip() throws {
        let original = makeItem(content: .secureNote(SecureNoteContent(
            notes: "Top secret note",
            customFields: [CustomField(name: "hint", value: "remember", type: .text, linkedId: nil)]
        )))

        let result = try roundTrip(original)
        guard case .secureNote(let orig) = original.content,
              case .secureNote(let res)  = result.content else {
            return XCTFail("Expected .secureNote")
        }
        XCTAssertEqual(res.notes, orig.notes)
        XCTAssertEqual(res.customFields[0].value, orig.customFields[0].value)
    }

    // MARK: - SSH Key round-trip

    func test_reverseMapper_sshKeyRoundTrip() throws {
        let original = makeItem(content: .sshKey(SSHKeyContent(
            privateKey: "-----BEGIN OPENSSH PRIVATE KEY-----\nABC\n-----END OPENSSH PRIVATE KEY-----",
            publicKey: "ssh-ed25519 YWJj user@host",
            keyFingerprint: "SHA256:abc123",
            notes: "Work laptop",
            customFields: []
        )))

        let result = try roundTrip(original)
        guard case .sshKey(let orig) = original.content,
              case .sshKey(let res)  = result.content else {
            return XCTFail("Expected .sshKey")
        }
        XCTAssertEqual(res.privateKey, orig.privateKey)
        XCTAssertEqual(res.publicKey, orig.publicKey)
        XCTAssertEqual(res.notes, orig.notes)
        XCTAssertEqual(res.keyFingerprint, "SHA256:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0")
    }

    // MARK: - Name and favorite preserved

    func test_reverseMapper_preservesNameAndFavorite() throws {
        let original = VaultItem(
            id: "fav-1",
            name: "My Favourite Login",
            isFavorite: true,
            isDeleted: false,
            creationDate: baseDate,
            revisionDate: baseDate,
            content: .secureNote(SecureNoteContent(notes: nil, customFields: []))
        )

        let result = try roundTrip(original)
        XCTAssertEqual(result.name, "My Favourite Login")
        XCTAssertTrue(result.isFavorite)
    }
}
