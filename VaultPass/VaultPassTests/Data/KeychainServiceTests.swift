import XCTest
import Security
import LocalAuthentication
@testable import VaultPass

/// Tests for KeychainServiceImpl using an in-memory Security boundary.
@MainActor
final class KeychainServiceTests: XCTestCase {

    private var sut: KeychainService!
    private let testKey = "bw.macos.test:key"

    override func setUp() async throws {
        try await super.setUp()
        sut = KeychainServiceImpl(useDataProtectionKeychain: false, client: ConsolidatedSecItemFake())
        // Clean up any leftover test data
        try? sut.delete(key: testKey)
    }

    override func tearDown() async throws {
        try? sut.delete(key: testKey)
        try await super.tearDown()
    }

    func testPromptMatrixForSignedMigrationLaunchAndSignOut() throws {
        for denied in [false, true] {
            let client = ConsolidatedSecItemFake()
            client.items[KeychainKey.activeUserId] = Data("user".utf8)
            client.requiresUI = denied
            let service = KeychainServiceImpl(useDataProtectionKeychain: true, client: client)
            if denied { XCTAssertThrowsError(try service.read(key: KeychainKey.activeUserId)) }
            else { XCTAssertEqual(try service.read(key: KeychainKey.activeUserId), Data("user".utf8)) }
            for _ in 0..<3 {
                service.reloadSession()
                _ = try? service.read(key: KeychainKey.activeUserId)
            }
            try service.delete(key: KeychainKey.activeUserId)
            service.reloadSession()
            XCTAssertThrowsError(try service.read(key: KeychainKey.activeUserId))
            XCTAssertEqual(client.interactiveReads, 0)
        }
    }

    func testCorruptMergeUsesOnlyMatchingKnownRevision() throws {
        let client = ConsolidatedSecItemFake()
        let service = KeychainServiceImpl(useDataProtectionKeychain: false, client: client)
        try service.write(data: Data("valid".utf8), key: "a")
        client.items["bw.macos:session-v1"] = Data("corrupt".utf8)
        try service.write(data: Data("new".utf8), key: "b")
        XCTAssertEqual(try service.read(key: "a"), Data("valid".utf8))
        client.items["bw.macos:session-v1"] = Data("corrupt".utf8)
        client.revisions["bw.macos:session-v1"] = Data("other-writer".utf8)
        XCTAssertThrowsError(try service.write(data: Data(), key: "c"))
    }

    func testUnreadableSignOutDoesNotReadSecrets() throws {
        let client = ConsolidatedSecItemFake()
        let service = KeychainServiceImpl(useDataProtectionKeychain: false, client: client)
        try service.write(data: Data("device".utf8), key: KeychainKey.deviceIdentifier)
        try service.write(data: Data("user".utf8), key: KeychainKey.activeUserId)
        service.reloadSession()
        client.requiresUI = true
        let before = client.interactiveReads
        try service.delete(key: KeychainKey.activeUserId)
        XCTAssertEqual(client.interactiveReads, before)
        XCTAssertEqual(try service.read(key: KeychainKey.deviceIdentifier), Data("device".utf8))
        XCTAssertThrowsError(try service.read(key: KeychainKey.activeUserId))
    }

    func testUIBlockedRefreshUsesKnownGeneration() throws {
        let client = ConsolidatedSecItemFake()
        let service = KeychainServiceImpl(useDataProtectionKeychain: false, client: client)
        try service.write(data: Data("old".utf8), key: "token")
        client.requiresUI = true
        try service.write(data: Data("new".utf8), key: "token")
        XCTAssertEqual(try service.read(key: "token"), Data("new".utf8))
    }

    func testFreshWriteReplacesCorruptSession() throws {
        let client = ConsolidatedSecItemFake()
        client.items["bw.macos:session-v1"] = Data("broken".utf8)
        let service = KeychainServiceImpl(useDataProtectionKeychain: false, client: client)
        XCTAssertThrowsError(try service.read(key: "a"))
        try service.write(data: Data("new".utf8), key: "a")
        XCTAssertEqual(try service.read(key: "a"), Data("new".utf8))
    }

    func testSignOutKeepsDeviceAndPreventsLegacyResurrection() throws {
        let client = ConsolidatedSecItemFake()
        let service = KeychainServiceImpl(useDataProtectionKeychain: false, client: client)
        try service.write(data: Data("device".utf8), key: KeychainKey.deviceIdentifier)
        try service.write(data: Data("token".utf8), key: "token")
        try service.delete(key: KeychainKey.activeUserId)
        service.reloadSession()
        XCTAssertEqual(try service.read(key: KeychainKey.deviceIdentifier), Data("device".utf8))
        XCTAssertThrowsError(try service.read(key: "token"))
    }

    func testReloadObservesAnotherWriter() throws {
        let client = ConsolidatedSecItemFake()
        let first = KeychainServiceImpl(useDataProtectionKeychain: false, client: client)
        let second = KeychainServiceImpl(useDataProtectionKeychain: false, client: client)
        try first.write(data: Data("first".utf8), key: "a")
        _ = try second.read(key: "a")
        try first.write(data: Data("second".utf8), key: "a")
        second.reloadSession()
        XCTAssertEqual(try second.read(key: "a"), Data("second".utf8))
    }

    func testLaunchAndUnlockReadConsolidatedItemOnce() throws {
        let client = ConsolidatedSecItemFake()
        let payload = Data("secret".utf8)
        client.items["bw.macos:session-v1"] = try JSONEncoder().encode(["version": Encoded.number(1), "values": Encoded.values(["a": payload, "b": payload])])
        let service = KeychainServiceImpl(useDataProtectionKeychain: false, client: client)
        for _ in 0..<5 {
            XCTAssertEqual(try service.read(key: "a"), payload)
            XCTAssertEqual(try service.read(key: "b"), payload)
        }
        XCTAssertEqual(client.reads, 1)
    }

    private enum Encoded: Encodable {
        case number(Int), values([String: Data])
        func encode(to encoder: Encoder) throws {
            var container = encoder.singleValueContainer()
            switch self {
            case .number(let value): try container.encode(value)
            case .values(let value): try container.encode(value)
            }
        }
    }

    func testMigrationCopiesVerifiesThenDeletes() throws {
        let client = ConsolidatedSecItemFake()
        client.items[KeychainKey.activeUserId] = Data("user".utf8)
        let service = KeychainServiceImpl(useDataProtectionKeychain: false, client: client)
        XCTAssertEqual(try service.read(key: KeychainKey.activeUserId), Data("user".utf8))
        XCTAssertNil(client.items[KeychainKey.activeUserId])
        XCTAssertNotNil(client.items["bw.macos:session-v1"])
    }

    func testMigrationInteractionRequiresFreshSignInWithoutDeleting() throws {
        let client = ConsolidatedSecItemFake()
        client.blockMigration = true
        client.items[KeychainKey.activeUserId] = Data("user".utf8)
        let service = KeychainServiceImpl(useDataProtectionKeychain: false, client: client)
        for _ in 0..<2 {
            XCTAssertThrowsError(try service.read(key: KeychainKey.activeUserId)) {
                XCTAssertEqual($0 as? KeychainError, .securityUpdateRequired)
            }
        }
        XCTAssertEqual(client.reads, 2)
        XCTAssertNotNil(client.items[KeychainKey.activeUserId])
    }

    func testWritesUpdateInPlaceAndSignOutClearsEverything() throws {
        let client = ConsolidatedSecItemFake()
        let service = KeychainServiceImpl(useDataProtectionKeychain: false, client: client)
        try service.write(data: Data("first".utf8), key: "a")
        try service.write(data: Data("second".utf8), key: "a")
        XCTAssertEqual(client.adds, 1)
        XCTAssertEqual(client.deletes, 0)
        XCTAssertEqual(try service.read(key: "a"), Data("second".utf8))
        try service.delete(key: KeychainKey.activeUserId)
        XCTAssertTrue(client.items.isEmpty)
        XCTAssertThrowsError(try service.read(key: "a"))
    }

    func testInterleavedWritersMergeLatestSnapshot() throws {
        let client = ConsolidatedSecItemFake()
        let first = KeychainServiceImpl(useDataProtectionKeychain: false, client: client)
        let second = KeychainServiceImpl(useDataProtectionKeychain: false, client: client)
        try first.write(data: Data("one".utf8), key: "a")
        _ = try second.read(key: "a")
        try first.write(data: Data("two".utf8), key: "b")
        try second.write(data: Data("three".utf8), key: "c")
        let observer = KeychainServiceImpl(useDataProtectionKeychain: false, client: client)
        XCTAssertEqual(try observer.read(key: "b"), Data("two".utf8))
        XCTAssertEqual(try observer.read(key: "c"), Data("three".utf8))
    }

    func testDeniedFallbackReadRequiresSecurityUpdateAndFreshSignInRecovers() throws {
        let client = ConsolidatedSecItemFake()
        client.items["bw.macos:session-v1"] = try JSONSerialization.data(withJSONObject: ["version": 1, "values": [:]])
        client.requiresUI = true
        let service = KeychainServiceImpl(useDataProtectionKeychain: false, client: client)
        XCTAssertThrowsError(try service.read(key: KeychainKey.activeUserId)) { error in
            XCTAssertEqual(error as? KeychainError, .securityUpdateRequired)
        }
        try service.write(data: Data("user".utf8), key: KeychainKey.activeUserId)
        XCTAssertEqual(try service.read(key: KeychainKey.activeUserId), Data("user".utf8))
    }

    /// After the master password was typed, a blocked legacy item is replaced silently
    /// or the denial is explained; a login-keychain password dialog never appears.
    func testFreshSignInReplacesBlockedItemWithoutPrompt() throws {
        let client = ConsolidatedSecItemFake()
        client.items["bw.macos:session-v1"] = try JSONSerialization.data(withJSONObject: ["version": 1, "values": [:]])
        client.requiresUI = true
        client.denyUpdate = true
        let service = KeychainServiceImpl(useDataProtectionKeychain: false, client: client)
        XCTAssertThrowsError(try service.read(key: KeychainKey.activeUserId))
        try service.write(data: Data("user".utf8), key: KeychainKey.activeUserId)
        XCTAssertEqual(client.interactiveMutations, 0)
        XCTAssertEqual(client.interactiveReads, 0)
        XCTAssertEqual(try service.read(key: KeychainKey.activeUserId), Data("user".utf8))
    }

    func testFreshSignInExplainsWhenBlockedItemCannotBeRemoved() throws {
        let client = ConsolidatedSecItemFake()
        client.items["bw.macos:session-v1"] = try JSONSerialization.data(withJSONObject: ["version": 1, "values": [:]])
        client.requiresUI = true
        client.denyUpdate = true
        client.denyDelete = true
        let service = KeychainServiceImpl(useDataProtectionKeychain: false, client: client)
        XCTAssertThrowsError(try service.read(key: KeychainKey.activeUserId))
        XCTAssertThrowsError(try service.write(data: Data("user".utf8), key: KeychainKey.activeUserId)) { error in
            XCTAssertEqual(error as? KeychainError, .securityUpdateRequired)
            XCTAssertTrue(error.localizedDescription.contains("Keychain Access"), "Denied access must be explained")
        }
        XCTAssertEqual(client.interactiveMutations, 0)
    }

    func testDeniedReadIsNotRetried() {
        let client = MigrationSecItemFake()
        client.legacyReadStatus = errSecUserCanceled
        let service = KeychainServiceImpl(useDataProtectionKeychain: false, client: client)
        XCTAssertThrowsError(try service.read(key: "a"))
        XCTAssertThrowsError(try service.read(key: "b"))
        XCTAssertEqual(client.operations, ["read-legacy"])
    }

    // MARK: - Write + Read

    func testWriteAndReadRoundTrip() throws {
        let data = Data("hello keychain".utf8)
        try sut.write(data: data, key: testKey)
        let result = try sut.read(key: testKey)
        XCTAssertEqual(result, data)
    }

    func testOverwriteReplacesValue() throws {
        try sut.write(data: Data("first".utf8), key: testKey)
        try sut.write(data: Data("second".utf8), key: testKey)
        let result = try sut.read(key: testKey)
        XCTAssertEqual(result, Data("second".utf8))
    }

    // MARK: - Delete

    func testDeleteRemovesItem() throws {
        try sut.write(data: Data("value".utf8), key: testKey)
        try sut.delete(key: testKey)
        XCTAssertThrowsError(try sut.read(key: testKey)) { error in
            XCTAssertEqual(error as? KeychainError, .itemNotFound)
        }
    }

    func testDeleteNonExistentItemDoesNotThrow() {
        XCTAssertNoThrow(try sut.delete(key: "bw.macos.test:nonexistent"))
    }

    // MARK: - Not found

    func testReadMissingKeyThrowsNotFound() {
        XCTAssertThrowsError(try sut.read(key: "bw.macos.test:missing")) { error in
            XCTAssertEqual(error as? KeychainError, .itemNotFound)
        }
    }

    // MARK: - Entitlement probe (#60)

    /// Regression test for the unsigned-build fallback (#60): an instance created with
    /// the auto-probe must be able to complete a write immediately after init — this is
    /// the operation that gates sign-in (device identifier storage).
    ///
    /// On runners without the `keychain-access-groups` entitlement (CI, Homebrew,
    /// teamless local builds) the probe must select the legacy login keychain; on
    /// entitled builds the data protection keychain is used directly. Either way the
    /// write must succeed. A read-based probe fails this test on unsigned runners:
    /// as of macOS 26.5 `SecItemCopyMatching` returns `errSecItemNotFound` without
    /// the entitlement, while `SecItemAdd` still fails with -34018.
    func testProbedInitCanWriteRegardlessOfEntitlement() throws {
        let probed = KeychainServiceImpl(client: ConsolidatedSecItemFake())
        let key = "bw.macos.test:probed-write"
        defer { try? probed.delete(key: key) }

        try probed.write(data: Data("probe".utf8), key: key)
        XCTAssertEqual(try probed.read(key: key), Data("probe".utf8))
    }
}


/// In-memory SecItem boundary: migration must never remove the only verified copy.
@MainActor
final class KeychainMigrationTests: XCTestCase {
    private let payload = Data("legacy-secret".utf8)

    func testCopyVerifyDeleteAndNoDoubleMigration() throws {
        let client = MigrationSecItemFake()
        client.legacy = payload
        let sut = KeychainServiceImpl(useDataProtectionKeychain: true, client: client)
        XCTAssertEqual(try sut.read(key: "account"), payload)
        XCTAssertEqual(client.operations, ["read-modern", "read-legacy", "add-modern", "read-modern", "delete-legacy"])
        XCTAssertNil(client.legacy)
        XCTAssertEqual(try sut.read(key: "account"), payload)
        XCTAssertEqual(client.operations.last, "read-modern")
        XCTAssertEqual(client.operations.filter { $0 == "add-modern" }.count, 1)
        XCTAssertEqual(client.lastAdd?[kSecAttrAccessible] as? String,
                       kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String)
    }

    func testCopyFailureKeepsLegacy() {
        let client = MigrationSecItemFake()
        client.legacy = payload
        client.addStatus = errSecAuthFailed
        let sut = KeychainServiceImpl(useDataProtectionKeychain: true, client: client)
        XCTAssertThrowsError(try sut.read(key: "account"))
        XCTAssertEqual(client.legacy, payload)
        XCTAssertFalse(client.operations.contains("delete-legacy"))
    }

    func testVerificationFailureKeepsLegacy() {
        let client = MigrationSecItemFake()
        client.legacy = payload
        client.corruptCopy = true
        let sut = KeychainServiceImpl(useDataProtectionKeychain: true, client: client)
        XCTAssertThrowsError(try sut.read(key: "account"))
        XCTAssertEqual(client.legacy, payload)
        XCTAssertFalse(client.operations.contains("delete-legacy"))
    }

    func testExistingModernItemNeverReadsLegacy() throws {
        let client = MigrationSecItemFake()
        client.modern = payload
        let sut = KeychainServiceImpl(useDataProtectionKeychain: true, client: client)
        XCTAssertEqual(try sut.read(key: "account"), payload)
        XCTAssertEqual(client.operations, ["read-modern"])
    }

    func testModernWriteFailureNeverFallsBack() {
        let client = MigrationSecItemFake()
        client.addStatus = errSecMissingEntitlement
        let sut = KeychainServiceImpl(useDataProtectionKeychain: true, client: client)
        XCTAssertThrowsError(try sut.write(data: payload, key: "account"))
        XCTAssertEqual(client.operations, ["add-modern"])
    }

    func testLegacyAuthorizationFailureDoesNotWriteOrDelete() {
        let client = MigrationSecItemFake()
        client.legacyReadStatus = errSecAuthFailed
        let sut = KeychainServiceImpl(useDataProtectionKeychain: true, client: client)
        XCTAssertThrowsError(try sut.read(key: "account"))
        XCTAssertEqual(client.operations, ["read-modern", "read-legacy"])
    }

    func testVerificationReadFailureKeepsLegacy() {
        let client = MigrationSecItemFake()
        client.legacy = payload
        client.verifyStatus = errSecInteractionNotAllowed
        let sut = KeychainServiceImpl(useDataProtectionKeychain: true, client: client)
        XCTAssertThrowsError(try sut.read(key: "account"))
        XCTAssertEqual(client.legacy, payload)
        XCTAssertFalse(client.operations.contains("delete-legacy"))
    }

    /// The copy is verified, so a failed legacy delete must not drop the session.
    func testDeleteFailureRetainsBothCopiesAndKeepsSession() throws {
        let client = MigrationSecItemFake()
        client.legacy = payload
        client.deleteStatus = errSecAuthFailed
        let sut = KeychainServiceImpl(useDataProtectionKeychain: true, client: client)
        XCTAssertEqual(try sut.read(key: "account"), payload)
        XCTAssertEqual(client.legacy, payload)
        XCTAssertEqual(client.modern, payload)
    }

    func testDuplicateRaceDoesNotOverwriteOrDeleteDifferentLegacyValue() {
        let client = MigrationSecItemFake()
        client.legacy = payload
        client.racingValue = Data("newer-value".utf8)
        let sut = KeychainServiceImpl(useDataProtectionKeychain: true, client: client)
        XCTAssertThrowsError(try sut.read(key: "account"))
        XCTAssertEqual(client.legacy, payload)
        XCTAssertEqual(client.modern, client.racingValue)
        XCTAssertFalse(client.operations.contains("delete-legacy"))
        XCTAssertFalse(client.operations.contains("update-modern"))
    }

    func testDuplicateRaceWithIdenticalValueCanFinishMigration() throws {
        let client = MigrationSecItemFake()
        client.legacy = payload
        client.racingValue = payload
        let sut = KeychainServiceImpl(useDataProtectionKeychain: true, client: client)
        XCTAssertEqual(try sut.read(key: "account"), payload)
        XCTAssertNil(client.legacy)
    }

    func testBiometricMigrationRetainsAccessControlAndAuthenticationContext() throws {
        let client = MigrationSecItemFake()
        client.legacy = payload
        let context = LAContext()
        let access = try XCTUnwrap(SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .biometryCurrentSet, nil))
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: "com.vaultpass.biometric",
            kSecAttrAccount: "account",
            kSecUseDataProtectionKeychain: true,
            kSecMatchLimit: kSecMatchLimitOne,
            kSecReturnData: true,
            kSecUseAuthenticationContext: context,
        ]
        XCTAssertEqual(try KeychainMigration.read(client: client, query: query) {
            [kSecAttrAccessControl: access]
        }, payload)
        XCTAssertTrue(client.lastAdd?[kSecUseAuthenticationContext] as? LAContext === context)
        XCTAssertNotNil(client.lastAdd?[kSecAttrAccessControl])
        XCTAssertNil(client.lastAdd?[kSecAttrAccessible])
        XCTAssertNil(client.lastAdd?[kSecMatchLimit])
        XCTAssertNil(client.lastAdd?[kSecReturnData])
        XCTAssertEqual(client.lastAdd?[kSecAttrService] as? String, "com.vaultpass.biometric")
        XCTAssertEqual(client.lastAdd?[kSecAttrAccount] as? String, "account")
        XCTAssertNil(client.legacy)
    }


}

private nonisolated final class MigrationSecItemFake: SecItemClient {
    var legacy: Data?
    var modern: Data?
    var operations: [String] = []
    var addStatus: OSStatus = errSecSuccess
    var corruptCopy = false
    var legacyReadStatus: OSStatus = errSecSuccess
    var verifyStatus: OSStatus = errSecSuccess
    var deleteStatus: OSStatus = errSecSuccess
    var racingValue: Data?
    var lastAdd: [CFString: Any]?

    private func modernQuery(_ query: [CFString: Any]) -> Bool {
        query[kSecUseDataProtectionKeychain] as? Bool == true
    }

    func copyMatching(_ query: [CFString: Any]) -> (OSStatus, AnyObject?) {
        let isModern = modernQuery(query)
        if !isModern && legacyReadStatus == errSecSuccess && query[kSecAttrAccount] as? String == "bw.macos:session-v1" { return (errSecItemNotFound, nil) }
        operations.append(isModern ? "read-modern" : "read-legacy")
        XCTAssertEqual(query[kSecMatchLimit] as? String, kSecMatchLimitOne as String)
        if !isModern && legacyReadStatus != errSecSuccess { return (legacyReadStatus, nil) }
        if isModern && operations.contains("add-modern") && verifyStatus != errSecSuccess {
            return (verifyStatus, nil)
        }
        let data = isModern ? modern : legacy
        return (data == nil ? errSecItemNotFound : errSecSuccess, data as AnyObject?)
    }

    func add(_ attributes: [CFString: Any]) -> OSStatus {
        operations.append(modernQuery(attributes) ? "add-modern" : "add-legacy")
        lastAdd = attributes
        if let racingValue { modern = racingValue; return errSecDuplicateItem }
        guard addStatus == errSecSuccess else { return addStatus }
        modern = corruptCopy ? Data("corrupt".utf8) : attributes[kSecValueData] as? Data
        return errSecSuccess
    }

    func update(_ query: [CFString: Any], attributes: [CFString: Any]) -> OSStatus {
        operations.append(modernQuery(query) ? "update-modern" : "update-legacy")
        return errSecSuccess
    }

    func delete(_ query: [CFString: Any]) -> OSStatus {
        operations.append(modernQuery(query) ? "delete-modern" : "delete-legacy")
        guard deleteStatus == errSecSuccess else { return deleteStatus }
        if modernQuery(query) { modern = nil } else { legacy = nil }
        return errSecSuccess
    }
}

nonisolated final class ConsolidatedSecItemFake: SecItemClient {
    var items: [String: Data] = [:]
    var reads = 0
    var interactiveReads = 0
    var adds = 0
    var deletes = 0
    var blockMigration = false
    var modernItems: [String: Data] = [:]
    var requiresUI = false
    var revisions: [String: Data] = [:]
    /// The stored legacy item belongs to another build: changing it would need a password.
    var denyUpdate = false
    var denyDelete = false
    /// Mutations that would have shown a login-keychain password dialog.
    var interactiveMutations = 0
    private var suppressed = false
    func withoutInteraction<T>(_ body: () throws -> T) throws -> T {
        let old = suppressed; suppressed = true; defer { suppressed = old }; return try body()
    }
    func copyMatching(_ query: [CFString: Any]) -> (OSStatus, AnyObject?) {
        reads += 1
        if query[kSecMatchLimit] as? String == kSecMatchLimitAll as String {
            if query[kSecReturnData] as? Bool == true { return (errSecParam, nil) }
            if blockMigration { return (errSecInteractionNotAllowed, nil) }
            let source = query[kSecUseDataProtectionKeychain] as? Bool == true ? modernItems : items
            let results = source.map { [kSecAttrAccount as String: $0.key] as [String: Any] }
            return (results.isEmpty ? errSecItemNotFound : errSecSuccess, results as AnyObject)
        }
        let key = query[kSecAttrAccount] as? String ?? ""
        let data = query[kSecUseDataProtectionKeychain] as? Bool == true ? modernItems[key] : items[key]
        if data != nil && requiresUI && !suppressed && query[kSecUseDataProtectionKeychain] as? Bool != true && query[kSecReturnData] as? Bool == true { interactiveReads += 1 }
        if requiresUI && suppressed && query[kSecReturnData] as? Bool == true { return (errSecInteractionNotAllowed, nil) }
        if query[kSecReturnAttributes] as? Bool == true, data != nil {
            var attrs: [String: Any] = [kSecAttrAccount as String: key]
            if let revision = revisions[key] { attrs[kSecAttrGeneric as String] = revision }
            if query[kSecReturnData] as? Bool == true { attrs[kSecValueData as String] = data }
            return (errSecSuccess, attrs as AnyObject)
        }
        return (data == nil ? errSecItemNotFound : errSecSuccess, data as AnyObject?)
    }
    func add(_ attributes: [CFString: Any]) -> OSStatus {
        adds += 1
        let key = attributes[kSecAttrAccount] as! String
        revisions[key] = attributes[kSecAttrGeneric] as? Data
        if attributes[kSecUseDataProtectionKeychain] as? Bool == true {
            guard modernItems[key] == nil else { return errSecDuplicateItem }
            modernItems[key] = attributes[kSecValueData] as? Data
            return errSecSuccess
        }
        guard items[key] == nil else { return errSecDuplicateItem }
        items[key] = attributes[kSecValueData] as? Data
        return errSecSuccess
    }
    func update(_ query: [CFString: Any], attributes: [CFString: Any]) -> OSStatus {
        let key = query[kSecAttrAccount] as! String
        if denyUpdate, items[key] != nil, query[kSecUseDataProtectionKeychain] as? Bool != true {
            if suppressed { return errSecInteractionNotAllowed }
            interactiveMutations += 1
        }
        if query[kSecUseDataProtectionKeychain] as? Bool == true {
            guard modernItems[key] != nil else { return errSecItemNotFound }
            modernItems[key] = attributes[kSecValueData] as? Data
            return errSecSuccess
        }
        guard items[key] != nil else { return errSecItemNotFound }
        revisions[key] = attributes[kSecAttrGeneric] as? Data
        items[key] = attributes[kSecValueData] as? Data
        return errSecSuccess
    }
    func delete(_ query: [CFString: Any]) -> OSStatus {
        deletes += 1
        if denyDelete, query[kSecUseDataProtectionKeychain] as? Bool != true,
           let key = query[kSecAttrAccount] as? String, items[key] != nil {
            if suppressed { return errSecInteractionNotAllowed }
            interactiveMutations += 1
        }
        if query[kSecUseDataProtectionKeychain] as? Bool == true { modernItems.removeValue(forKey: query[kSecAttrAccount] as! String) }
        else { items.removeValue(forKey: query[kSecAttrAccount] as! String) }
        return errSecSuccess
    }
}
