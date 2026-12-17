import XCTest
@testable import VaultPass

/// Defences against a hostile or compromised server: KDF floor and pin, MAC stripping,
/// organization key pinning, bounded responses and redirect handling.
@MainActor
final class HostileServerHardeningTests: XCTestCase {

    override func tearDown() async throws {
        StubURLProtocol.reset()
        try await super.tearDown()
    }

    private static func pbkdf2(_ iterations: Int) -> KdfParams {
        KdfParams(type: .pbkdf2, iterations: iterations, memory: nil, parallelism: nil)
    }

    private static func argon2(_ iterations: Int, _ memory: Int, _ parallelism: Int) -> KdfParams {
        KdfParams(type: .argon2id, iterations: iterations, memory: memory, parallelism: parallelism)
    }

    private static let keys = CryptoKeys(encryptionKey: Data(repeating: 1, count: 32), macKey: Data(repeating: 2, count: 32))

    // MARK: - KDF policy

    func testKdfPolicy_minimumsMatchBitwardenClients() {
        XCTAssertFalse(KdfPolicy.meetsMinimum(Self.pbkdf2(1)))
        XCTAssertFalse(KdfPolicy.meetsMinimum(Self.pbkdf2(4_999)))
        XCTAssertTrue(KdfPolicy.meetsMinimum(Self.pbkdf2(5_000)))
        XCTAssertFalse(KdfPolicy.meetsMinimum(Self.argon2(1, 64, 4)))
        XCTAssertFalse(KdfPolicy.meetsMinimum(Self.argon2(3, 15, 4)))
        XCTAssertFalse(KdfPolicy.meetsMinimum(Self.argon2(3, 64, 0)))
        XCTAssertTrue(KdfPolicy.meetsMinimum(Self.argon2(2, 16, 1)))
    }

    func testKdfPolicy_weakerAndRecommended() {
        XCTAssertTrue(KdfPolicy.isWeaker(Self.pbkdf2(100_000), than: Self.pbkdf2(600_000)))
        XCTAssertFalse(KdfPolicy.isWeaker(Self.pbkdf2(600_000), than: Self.pbkdf2(600_000)))
        XCTAssertTrue(KdfPolicy.isWeaker(Self.argon2(3, 32, 4), than: Self.argon2(3, 64, 4)))
        XCTAssertTrue(KdfPolicy.isWeaker(Self.pbkdf2(2_000_000), than: Self.argon2(3, 64, 4)))
        XCTAssertFalse(KdfPolicy.isWeaker(Self.argon2(3, 64, 4), than: Self.pbkdf2(600_000)))
        XCTAssertTrue(KdfPolicy.isBelowRecommended(Self.pbkdf2(100_000)))
        XCTAssertFalse(KdfPolicy.isBelowRecommended(Self.pbkdf2(600_000)))
    }

    func testMakeMasterKey_refusesOneIteration() async {
        do {
            _ = try await VaultPassCryptoServiceImpl().makeMasterKey(password: Data("pw".utf8), email: "user@example.com", kdf: Self.pbkdf2(1))
            XCTFail("Expected kdfTooWeak")
        } catch {
            XCTAssertEqual(error as? VaultPassCryptoServiceError, .kdfTooWeak)
        }
    }

    // MARK: - KDF pin in sign-in

    private func makeAuth(keychain: MockKeychainService, api: MockVaultPassAPIClient) async throws -> AuthRepositoryImpl {
        let auth = AuthRepositoryImpl(apiClient: api, crypto: MockVaultPassCryptoService(), keychain: keychain,
                                      biometricKeychain: MockBiometricKeychainService())
        try await auth.setServerEnvironment(ServerEnvironment(base: URL(string: "https://vault.example.com")!, overrides: nil))
        return auth
    }

    func testLogin_belowMinimum_stopsBeforeHashing() async throws {
        let api = MockVaultPassAPIClient()
        api.preLoginResponse = PreLoginResponse(kdf: 0, kdfIterations: 1, kdfMemory: nil, kdfParallelism: nil)
        let auth = try await makeAuth(keychain: MockKeychainService(), api: api)
        do {
            _ = try await auth.loginWithPassword(email: "user@example.com", masterPassword: Data("pw".utf8))
            XCTFail("Expected kdfTooWeak")
        } catch {
            XCTAssertEqual(error as? VaultPassCryptoServiceError, .kdfTooWeak)
        }
    }

    func testLogin_weakerThanPinned_asksAndStopsWhenRefused() async throws {
        let keychain = MockKeychainService()
        let environment = ServerEnvironment(base: URL(string: "https://vault.example.com")!, overrides: nil)
        try keychain.write(data: JSONEncoder().encode(Self.pbkdf2(600_000)),
                           key: AuthRepositoryImpl.kdfPinKey(email: "user@example.com", environment: environment))
        let api = MockVaultPassAPIClient()
        api.preLoginResponse = PreLoginResponse(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil)
        let auth = try await makeAuth(keychain: keychain, api: api)
        var asked: SecurityConfirmation?
        auth.confirmSecurityChange = { request in asked = request; return false }
        do {
            _ = try await auth.loginWithPassword(email: "User@Example.com ", masterPassword: Data("pw".utf8))
            XCTFail("Expected kdfDowngradeRejected")
        } catch {
            XCTAssertEqual(error as? CoreSecurityError, .kdfDowngradeRejected)
        }
        XCTAssertEqual(asked?.title, "Weaker Password Protection")
    }

    func testLogin_weakerThanPinned_withoutPrompt_failsClosed() async throws {
        let keychain = MockKeychainService()
        let environment = ServerEnvironment(base: URL(string: "https://vault.example.com")!, overrides: nil)
        try keychain.write(data: JSONEncoder().encode(Self.argon2(3, 64, 4)),
                           key: AuthRepositoryImpl.kdfPinKey(email: "user@example.com", environment: environment))
        let api = MockVaultPassAPIClient()
        api.preLoginResponse = PreLoginResponse(kdf: 0, kdfIterations: 600_000, kdfMemory: nil, kdfParallelism: nil)
        let auth = try await makeAuth(keychain: keychain, api: api)
        do {
            _ = try await auth.loginWithPassword(email: "user@example.com", masterPassword: Data("pw".utf8))
            XCTFail("Expected kdfDowngradeRejected")
        } catch {
            XCTAssertEqual(error as? CoreSecurityError, .kdfDowngradeRejected)
        }
    }

    func testKdfPinKey_isPerServerAndNormalizedEmail() {
        let a = ServerEnvironment(base: URL(string: "https://vault.example.com")!, overrides: nil)
        let b = ServerEnvironment(base: URL(string: "https://other.example.com")!, overrides: nil)
        XCTAssertEqual(AuthRepositoryImpl.kdfPinKey(email: " User@Example.com", environment: a),
                       AuthRepositoryImpl.kdfPinKey(email: "user@example.com", environment: a))
        XCTAssertNotEqual(AuthRepositoryImpl.kdfPinKey(email: "user@example.com", environment: a),
                          AuthRepositoryImpl.kdfPinKey(email: "user@example.com", environment: b))
        XCTAssertFalse(AuthRepositoryImpl.kdfPinKey(email: "user@example.com", environment: a).contains("example"))
    }

    // MARK: - MAC stripping

    private static let typeZero = "0." + Data(count: 16).base64EncodedString() + "|" + Data(count: 32).base64EncodedString()

    func testEncString_typeZeroRefusedWhenKeyHasMac() throws {
        XCTAssertThrowsError(try EncString(string: Self.typeZero).decrypt(keys: Self.keys)) { error in
            XCTAssertEqual(error as? EncStringError, .unauthenticatedCiphertext)
        }
    }

    func testDecryptSymmetricKey_typeZeroIsLegacyError() async {
        do {
            _ = try await VaultPassCryptoServiceImpl().decryptSymmetricKey(encUserKey: Self.typeZero, stretchedKeys: Self.keys)
            XCTFail("Expected legacyEncryptionKey")
        } catch {
            XCTAssertEqual(error as? VaultPassCryptoServiceError, .legacyEncryptionKey)
            XCTAssertFalse((error as? LocalizedError)?.errorDescription?.isEmpty ?? true)
        }
    }

    // MARK: - Organization key pins

    private nonisolated final class MemoryStore: @unchecked Sendable {
        private let lock = NSLock()
        private var items: [String: Data] = [:]
        func read(_ key: String) throws -> Data {
            guard let value = lock.withLock({ items[key] }) else { throw KeychainError.itemNotFound }
            return value
        }
        func write(_ data: Data, _ key: String) throws {
            lock.withLock { items[key] = data }
        }
        var keys: [String] { lock.withLock { Array(items.keys) } }
    }

    private func makePins(_ store: MemoryStore) -> OrganizationKeyPins {
        OrganizationKeyPins(read: { try store.read($0) }, write: { try store.write($0, $1) })
    }

    func testPins_firstUseTrusted_changeDetected_trustRepins() throws {
        let store = MemoryStore()
        let pins = makePins(store)
        let original = Self.keys
        let substituted = CryptoKeys(encryptionKey: Data(repeating: 9, count: 32), macKey: Data(repeating: 8, count: 32))

        XCTAssertEqual(try pins.changedOrganizations(["org": original], account: "acct"), [])
        XCTAssertEqual(try pins.changedOrganizations(["org": original], account: "acct"), [])
        XCTAssertEqual(try pins.changedOrganizations(["org": substituted], account: "acct"), ["org"])
        // Still blocked on the next sync: the old pin stays until the user confirms.
        XCTAssertEqual(try makePins(store).changedOrganizations(["org": substituted], account: "acct"), ["org"])

        try pins.trust(["org": substituted], account: "acct")
        XCTAssertEqual(try pins.changedOrganizations(["org": substituted], account: "acct"), [])
        // Pins are per account.
        XCTAssertEqual(try pins.changedOrganizations(["org": original], account: "other"), [])
        XCTAssertEqual(Set(store.keys), [OrganizationKeyPins.keychainKey(account: "acct"),
                                         OrganizationKeyPins.keychainKey(account: "other")])
    }

    func testPins_fingerprintIsKeyedAndDoesNotContainKey() {
        let a = OrganizationKeyPins.fingerprint(Self.keys, secret: Data(repeating: 1, count: 32))
        let b = OrganizationKeyPins.fingerprint(Self.keys, secret: Data(repeating: 2, count: 32))
        XCTAssertNotEqual(a, b)
        XCTAssertEqual(a.count, 32)
        XCTAssertNotEqual(a, Self.keys.encryptionKey)
    }

    // MARK: - API client: untrusted organizations, limits, transport

    func testUntrustedOrganization_blocksWritesWithoutRequest() async throws {
        StubURLProtocol.requestHandler = { _, _ in (200, Data("{}".utf8)) }
        let client = VaultPassAPIClientImpl(session: StubURLProtocol.makeSession())
        await client.setBaseURL(URL(string: "https://vault.example.com")!)
        await client.setUntrustedOrganizations(["org"], cipherIDs: ["c1"])
        do {
            _ = try await client.createCollection(organizationId: "org", encryptedName: "2.x|y|z")
            XCTFail("Expected organizationKeyChanged")
        } catch {
            guard case APIError.organizationKeyChanged = error else { return XCTFail("Unexpected \(error)") }
        }
        XCTAssertNil(StubURLProtocol.lastRequest)
    }

    func testUntrustedOrganizationItem_blocksItemScopedWrites() async throws {
        StubURLProtocol.requestHandler = { _, _ in (200, Data("{}".utf8)) }
        let client = VaultPassAPIClientImpl(session: StubURLProtocol.makeSession())
        await client.setBaseURL(URL(string: "https://vault.example.com")!)
        await client.setUntrustedOrganizations(["org"], cipherIDs: ["c1"])
        let metadata = AttachmentMetadataRequest(fileName: "2.a|b|c", key: "2.a|b|c", fileSize: 1, adminRequest: false)
        let writes: [(String, () async throws -> Void)] = [
            ("metadata", { _ = try await client.createAttachmentMetadata(cipherId: "c1", body: metadata) }),
            ("upload", { try await client.uploadAttachmentBitwardenHosted(cipherId: "c1", attachmentId: "a", encryptedBlob: Data([1]), progress: nil) }),
            ("delete attachment", { try await client.deleteAttachment(cipherId: "c1", attachmentId: "a") }),
            ("collections", { try await client.updateCipherCollections(id: "c1", collectionIds: ["col"]) }),
            ("soft delete", { try await client.softDeleteCipher(id: "c1") }),
            ("restore", { try await client.restoreCipher(id: "c1") }),
            ("delete collection", { try await client.deleteCollection(id: "col", organizationId: "org") }),
        ]
        for (name, write) in writes {
            do {
                try await write()
                XCTFail("\(name) was not blocked")
            } catch {
                guard case APIError.organizationKeyChanged = error else { return XCTFail("\(name): \(error)") }
            }
        }
        XCTAssertNil(StubURLProtocol.lastRequest)
    }

    func testAzureUpload_checkedAgainstItsMetadataRequest() async throws {
        let signed = "https://blob.example.com/upload?sig=x"
        StubURLProtocol.requestHandler = { _, _ in
            (200, Data(#"{"attachmentId":"a","url":"\#(signed)","fileUploadType":1}"#.utf8))
        }
        let client = VaultPassAPIClientImpl(session: StubURLProtocol.makeSession())
        await client.setBaseURL(URL(string: "https://vault.example.com")!)
        let metadata = AttachmentMetadataRequest(fileName: "2.a|b|c", key: "2.a|b|c", fileSize: 1, adminRequest: false)
        _ = try await client.createAttachmentMetadata(cipherId: "c1", body: metadata)
        // The key changes between metadata and blob upload.
        await client.setUntrustedOrganizations(["org"], cipherIDs: ["c1"])
        do {
            try await client.uploadAttachmentAzure(signedURL: URL(string: signed)!, encryptedBlob: Data([1]), progress: nil)
            XCTFail("Expected organizationKeyChanged")
        } catch {
            guard case APIError.organizationKeyChanged = error else { return XCTFail("Unexpected \(error)") }
        }
    }

    func testOversizedResponse_isRefused() async throws {
        let huge = Data(repeating: 0x20, count: ResponseLimit.standard + 1)
        StubURLProtocol.requestHandler = { _, _ in (200, huge) }
        let client = VaultPassAPIClientImpl(session: StubURLProtocol.makeSession())
        await client.setBaseURL(URL(string: "https://vault.example.com")!)
        do {
            _ = try await client.preLogin(email: "user@example.com")
            XCTFail("Expected responseTooLarge")
        } catch {
            guard case APIError.responseTooLarge = error else { return XCTFail("Unexpected \(error)") }
        }
    }

    func testPlainHTTP_isRefusedBeforeSending() async throws {
        StubURLProtocol.requestHandler = { _, _ in (200, Data("{}".utf8)) }
        let client = VaultPassAPIClientImpl(session: StubURLProtocol.makeSession())
        await client.setBaseURL(URL(string: "http://vault.example.com")!)
        do {
            _ = try await client.preLogin(email: "user@example.com")
            XCTFail("Expected insecureConnection")
        } catch {
            guard case APIError.insecureConnection = error else { return XCTFail("Unexpected \(error)") }
        }
        XCTAssertNil(StubURLProtocol.lastRequest)
    }

    func testRedirectGuard_allowsOnlySameHTTPSHostAndPort() {
        let origin = URL(string: "https://vault.example.com/api/sync")
        XCTAssertTrue(SameHostRedirectGuard.allows(from: origin, to: URL(string: "https://VAULT.example.com/api/sync2")))
        XCTAssertTrue(SameHostRedirectGuard.allows(from: origin, to: URL(string: "https://vault.example.com:443/x")))
        XCTAssertFalse(SameHostRedirectGuard.allows(from: origin, to: URL(string: "http://vault.example.com/x")))
        XCTAssertFalse(SameHostRedirectGuard.allows(from: origin, to: URL(string: "https://evil.example.net/x")))
        XCTAssertFalse(SameHostRedirectGuard.allows(from: origin, to: URL(string: "https://vault.example.com:8443/x")))
        XCTAssertFalse(SameHostRedirectGuard.allows(from: origin, to: URL(string: "https://user:pw@vault.example.com/x")))
        XCTAssertFalse(SameHostRedirectGuard.allows(from: nil, to: origin))
    }

    // MARK: - Prompts and synced settings

    func testSecurityPrompts_newerRequestRefusesOlderOne() async {
        let prompts = SecurityPrompts()
        let first = Task { await prompts.ask(SecurityConfirmation(title: "A", message: "", confirmTitle: "OK")) }
        await Task.yield()
        let second = Task { await prompts.ask(SecurityConfirmation(title: "B", message: "", confirmTitle: "OK")) }
        while prompts.pending?.title != "B" { await Task.yield() }
        prompts.answer(true)
        let firstAnswer = await first.value
        let secondAnswer = await second.value
        XCTAssertFalse(firstAnswer)
        XCTAssertTrue(secondAnswer)
        XCTAssertNil(prompts.pending)
    }

    func testItemHistory_anotherMacCanStopButNotStartRecording() {
        XCTAssertFalse(AppVisibilityPolicy.stricterItemHistory(local: true, remote: false))
        XCTAssertFalse(AppVisibilityPolicy.stricterItemHistory(local: false, remote: true))
        XCTAssertTrue(AppVisibilityPolicy.stricterItemHistory(local: true, remote: true))
    }
}
