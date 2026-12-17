import XCTest
@testable import VaultPass

/// map(raw) → draft → toRawCipher must return what another Bitwarden client wrote.
final class CipherRoundTripTests: XCTestCase {
    private let keys = CryptoKeys(encryptionKey: Data(repeating: 3, count: 32), macKey: Data(repeating: 4, count: 32))

    private func enc(_ text: String, _ keys: CryptoKeys? = nil) throws -> String {
        try EncString.encrypt(data: Data(text.utf8), keys: keys ?? self.keys).toString()
    }

    private func decode(_ object: [String: Any]) throws -> RawCipher {
        try JSONDecoder().decode(RawCipher.self, from: JSONSerialization.data(withJSONObject: object))
    }

    /// JSON with server-only keys and nulls removed, for comparison.
    private func normalized(_ object: Any) -> Any {
        if let dictionary = object as? [String: Any] {
            var result: [String: Any] = [:]
            for (key, value) in dictionary where !(value is NSNull)
                && !["creationDate", "deletedDate"].contains(key) && !RawCipher.responseOnlyKeys.contains(key) {
                result[key] = normalized(value)
            }
            return result
        }
        if let array = object as? [Any] { return array.map(normalized) }
        return object
    }

    private func assertRoundTrip(_ object: [String: Any], file: StaticString = #filePath, line: UInt = #line) throws {
        let raw = try decode(object)
        let item = try CipherMapper().map(raw: raw, vaultKeys: keys).item
        let saved = try CipherMapper().toRawCipher(DraftVaultItem(item), encryptedWith: keys)
        let json = try JSONSerialization.jsonObject(with: JSONEncoder().encode(saved))
        XCTAssertEqual(normalized(json) as? NSDictionary, normalized(object) as? NSDictionary, file: file, line: line)
    }

    private func base(_ type: Int) throws -> [String: Any] {
        ["id": "cipher", "type": type, "favorite": true, "reprompt": 1, "folderId": "folder",
         "name": try enc("Name"), "notes": try enc("Notes"), "revisionDate": "2026-12-16T01:00:00.000Z",
         "collectionIds": [String](),
         "archivedDate": "2026-12-01T00:00:00Z", "edit": true, "object": "cipherDetails",
         "futureTopLevel": ["nested": [1, 2.5, "x", false]],
         "fields": [["type": 0, "name": try enc("Text"), "value": try enc("value"), "futureFieldKey": 7],
                    ["type": 1, "value": try enc("unnamed hidden")],
                    ["type": 3, "name": try enc("Linked"), "linkedId": 100],
                    ["type": 9, "name": try enc("Future type"), "value": try enc("x")]],
         "passwordHistory": [["password": try enc("old"), "lastUsedDate": "2026-01-01T00:00:00.000Z", "futureHistoryKey": "k"]]]
    }

    func testLoginRoundTripKeepsEverythingAnotherClientWrote() throws {
        var object = try base(1)
        object["login"] = [
            "username": try enc(""), "password": try enc("secret"), "totp": try enc("JBSWY3DPEHPK3PXP"),
            "autofillOnPageLoad": true, "passwordRevisionDate": "2026-02-02T00:00:00.000Z",
            "uri": try enc("https://legacy.example"),
            "uris": [["uri": try enc("https://a.example"), "match": 4, "uriChecksum": try enc("sum"), "futureUriKey": 1],
                     ["match": 2],
                     ["uri": try enc("myapp://open"), "match": 42]],
            "fido2Credentials": [["credentialId": try enc("b64.AQ"), "keyType": try enc("public-key"),
                                  "keyAlgorithm": try enc("ECDSA"), "keyCurve": try enc("P-256"),
                                  "keyValue": try enc("opaque"), "rpId": try enc("a.example"),
                                  "userHandle": try enc("AQ"), "userName": try enc("alice"), "counter": try enc("0"),
                                  "rpName": try enc("A"), "userDisplayName": try enc("Alice"),
                                  "discoverable": try enc("true"), "creationDate": "2026-03-03T00:00:00.000Z",
                                  "futurePasskeyKey": "kept"]]]
        try assertRoundTrip(object)
    }

    func testEveryOtherTypeRoundTrips() throws {
        var card = try base(3)
        card["card"] = ["cardholderName": try enc("Alice"), "brand": try enc("Visa"), "number": try enc("4111"),
                        "expMonth": try enc("09"), "expYear": try enc("2030"), "code": try enc("123"), "futureCard": true]
        try assertRoundTrip(card)
        var identity = try base(4)
        identity["identity"] = ["firstName": try enc("Alice"), "username": try enc(""), "ssn": try enc("1"),
                                "passportNumber": try enc("P1"), "licenseNumber": try enc("L1"), "futureIdentity": "x"]
        try assertRoundTrip(identity)
        var note = try base(2)
        note["secureNote"] = ["type": 0, "futureNote": 1]
        try assertRoundTrip(note)
        var ssh = try base(5)
        ssh["sshKey"] = ["privateKey": try enc("private"), "publicKey": try enc("ssh-ed25519 AAAA"),
                         "keyFingerprint": try enc("SHA256:x"), "futureSSH": 1]
        try assertRoundTrip(ssh)
    }

    func testPerItemKeyIsKeptAndFieldsUseIt() throws {
        let itemKey = CryptoKeys(encryptionKey: Data(repeating: 7, count: 32), macKey: Data(repeating: 8, count: 32))
        var object = try base(2)
        object["key"] = try EncString.encrypt(data: itemKey.encryptionKey + itemKey.macKey, keys: keys).toString()
        object["name"] = try enc("Name", itemKey)
        object["notes"] = try enc("Notes", itemKey)
        object["fields"] = nil
        object["passwordHistory"] = nil
        object["secureNote"] = ["type": 0]
        try assertRoundTrip(object)
    }

    func testPasswordHistoryIsMappedNewestFirstAndSkipsBrokenEntries() throws {
        var object = try base(1)
        object["login"] = ["password": try enc("current")]
        object["passwordHistory"] = [["password": try enc("older"), "lastUsedDate": "2026-01-01T00:00:00.000Z"],
                                     ["password": "2.broken|broken|broken", "lastUsedDate": "2026-03-01T00:00:00.000Z"],
                                     ["password": try enc("newer"), "lastUsedDate": "2026-02-01T00:00:00Z"]]
        let item = try CipherMapper().map(raw: try decode(object), vaultKeys: keys).item
        guard case .login(let login) = item.content else { return XCTFail("Expected login") }
        XCTAssertEqual(login.passwordHistory.map(\.password), ["newer", "older"])

        // Saving unchanged keeps the raw history exactly once, including the unreadable entry.
        let saved = try CipherMapper().toRawCipher(DraftVaultItem(item), encryptedWith: keys)
        XCTAssertEqual(saved.passwordHistory?.count, 3)
        XCTAssertEqual(saved.passwordHistory?[1].password, "2.broken|broken|broken")

        // A password change prepends the old password once, capped at five entries.
        var draft = DraftVaultItem(item)
        guard case .login(var edited) = draft.content else { return XCTFail("Expected login") }
        edited.password = "changed"
        draft.content = .login(edited)
        let changed = try CipherMapper().toRawCipher(draft, encryptedWith: keys)
        XCTAssertEqual(changed.passwordHistory?.count, 4)
        let remapped = try CipherMapper().map(raw: changed, vaultKeys: keys).item
        guard case .login(let after) = remapped.content else { return XCTFail("Expected login") }
        XCTAssertEqual(after.passwordHistory.first?.password, "current")
        XCTAssertEqual(after.passwordHistory.filter { $0.password == "current" }.count, 1)
    }

    func testServerPermissionsAreReadButNeverSentBack() throws {
        var object = try base(2)
        object["secureNote"] = ["type": 0]
        object["organizationId"] = nil
        object["edit"] = false
        object["viewPassword"] = false
        object["permissions"] = ["delete": false, "restore": true]
        let raw = try decode(object)
        XCTAssertEqual(raw.edit, false)
        XCTAssertEqual(raw.viewPassword, false)
        XCTAssertEqual(raw.permission("restore"), true)
        let body = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(raw)) as? [String: Any])
        for key in ["edit", "viewPassword", "permissions", "object", "archivedDate"] { XCTAssertNil(body[key]) }
        XCTAssertNotNil(body["futureTopLevel"])
    }
}

@MainActor
final class CollectionPermissionTests: XCTestCase {
    func testRawCollectionDecodesBothCasings() throws {
        for json in [#"{"id":"c","organizationId":"o","name":"n","readOnly":true,"hidePasswords":true}"#,
                     #"{"Id":"c","OrganizationId":"o","Name":"n","ReadOnly":true,"HidePasswords":true}"#] {
            let raw = try JSONDecoder().decode(RawCollection.self, from: Data(json.utf8))
            let collection = OrgCollection(raw, name: "Decrypted")
            XCTAssertTrue(collection.readOnly)
            XCTAssertTrue(collection.hidePasswords)
        }
        let old = try JSONDecoder().decode(RawCollection.self, from: Data(#"{"id":"c","organizationId":"o","name":"n"}"#.utf8))
        XCTAssertFalse(old.readOnly)
        XCTAssertFalse(old.hidePasswords)
    }

    private func item(_ collections: [String], access: ItemAccess = .unrestricted) -> VaultItem {
        VaultItem(id: "i", name: "Item", isFavorite: false, isDeleted: false, creationDate: .distantPast,
                  revisionDate: .distantPast, content: .secureNote(.init(notes: nil, customFields: [])),
                  organizationId: "o", collectionIds: collections, access: access)
    }

    func testAccessIsTheMostPermissiveKnownCollectionAndServerFlagWins() {
        let readOnly = OrgCollection(id: "r", organizationId: "o", name: "R", readOnly: true, hidePasswords: true)
        let writable = OrgCollection(id: "w", organizationId: "o", name: "W")
        XCTAssertFalse(item(["r"]).canEdit(in: [readOnly, writable]))
        XCTAssertFalse(item(["r"]).canViewPassword(in: [readOnly]))
        XCTAssertTrue(item(["r", "w"]).canEdit(in: [readOnly, writable]))
        XCTAssertTrue(item(["r", "unknown"]).canEdit(in: [readOnly]), "Unknown membership defers to the server")
        XCTAssertTrue(item(["r"], access: ItemAccess(edit: true)).canEdit(in: [readOnly]))
        XCTAssertFalse(item(["w"], access: ItemAccess(viewPassword: false)).canViewPassword(in: [writable]))
    }

    private let keys = CryptoKeys(encryptionKey: Data(repeating: 1, count: 32), macKey: Data(repeating: 2, count: 32))

    private func repository(_ api: MockVaultPassAPIClient, collections: [OrgCollection], item: VaultItem) async -> VaultRepositoryImpl {
        let crypto = MockVaultPassCryptoService()
        crypto.stubbedVaultKeys = keys
        await crypto.unlockWith(keys: keys)
        let repository = VaultRepositoryImpl(apiClient: api, crypto: crypto)
        await repository.populate(items: [item], folders: [], organizations: [], collections: collections, syncedAt: Date())
        return repository
    }

    func testReadOnlyItemRefusesEditsButAllowsFavorite() async throws {
        let api = MockVaultPassAPIClient()
        let readOnly = OrgCollection(id: "r", organizationId: "o", name: "R", readOnly: true)
        let source = item(["r"])
        let repository = await repository(api, collections: [readOnly], item: source)
        var draft = DraftVaultItem(source)
        draft.name = "Changed"
        do {
            _ = try await repository.update(draft)
            XCTFail("Read-only items must not be saved")
        } catch {
            guard case VaultError.readOnlyItem = error else { return XCTFail("Unexpected \(error)") }
        }
        do {
            try await repository.deleteItem(id: source.id)
            XCTFail("Read-only items must not be deleted")
        } catch {
            guard case VaultError.readOnlyItem = error else { return XCTFail("Unexpected \(error)") }
        }
        var favorite = DraftVaultItem(source)
        favorite.isFavorite = true
        let updated = try await repository.update(favorite)
        XCTAssertTrue(updated.isFavorite)
        XCTAssertEqual(api.updateCipherCallCount, 0, "Favorite uses the per-user partial endpoint")
    }
}
