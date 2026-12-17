import XCTest
@testable import VaultPass

final class SafariWebExtensionTests: XCTestCase {
    func testMessageValidation() {
        XCTAssertNil(WebVaultRequest(["action": "unknown"]))
        XCTAssertNil(WebVaultRequest(["action": "list", "url": "http://example.com", "tab": 1]))
        XCTAssertNil(WebVaultRequest(["action": "list", "url": "https://example.com", "tab": true]))
        XCTAssertNotNil(WebVaultRequest(["action": "list", "url": "https://example.com", "tab": 1]))
    }
    func testOriginCanonicalization() {
        XCTAssertEqual(WebVaultRequest.origin("https://EXAMPLE.com/path"), "https://example.com:443")
        XCTAssertNil(WebVaultRequest.origin("https://user:secret@example.com"))
        XCTAssertNil(WebVaultRequest.origin("javascript:alert(1)"))
    }
    @MainActor func testKilledProcessRequiresUnlock() async {
        let service = SafariWebVaultSession()
        let reply = await service.respond(["action": "list", "url": "https://example.com", "tab": 1])
        XCTAssertEqual(reply["status"] as? String, "locked")
        XCTAssertNil(reply["password"])
        XCTAssertNil(reply["totp"])
    }
}

@MainActor private final class WebVaultFake: CredentialVault {
    var hasPartialVault = false
    var unlockedAccountID: String? = "account"
    var revoked = false
    var locks = 0
    var reprompt = 0
    var unreadable = false
    private final class Unreadable: CipherPreservedState { nonisolated var hasUnreadableFields: Bool { true } }
    let login = LoginContent(username: "user", password: "never-display-this-secret",
                             uris: [LoginURI(uri: "https://example.com", matchType: nil)],
                             totp: nil, notes: nil, customFields: [])
    func unlock(password: Data, scope: CredentialListScope) async throws -> [VaultItem] { [] }
    func unlockWithBiometrics(scope: CredentialListScope) async throws -> [VaultItem] {
        var login = login
        if unreadable { login.updateContext = CipherUpdateContext(state: Unreadable()) }
        return [VaultItem(id: "item", name: "Example", isFavorite: false, isDeleted: false,
                   creationDate: .distantPast, revisionDate: .distantPast, content: .login(login), reprompt: reprompt)]
    }
    func credential(record: String) async throws -> LoginContent {
        if revoked { throw OfflineCredentialError.unavailable }
        return login
    }
    func validate() async throws { if revoked { throw OfflineCredentialError.unavailable } }
    func lock() async { locks += 1 }
}

extension SafariWebExtensionTests {
    @MainActor func testIdleLockAndAccountRevocation() async {
        let vault = WebVaultFake()
        var date = Date()
        let service = SafariWebVaultSession(vault: vault, now: { date })
        let base: [String: Any] = ["url": "https://example.com", "tab": 1]
        _ = await service.respond(base.merging(["action": "unlock"]) { _, b in b })
        date.addTimeInterval(61)
        let expired = await service.respond(base.merging(["action": "list"]) { _, b in b })
        XCTAssertEqual(expired["status"] as? String, "locked")
        _ = await service.respond(base.merging(["action": "unlock"]) { _, b in b })
        vault.revoked = true
        let revoked = await service.respond(base.merging(["action": "list"]) { _, b in b })
        XCTAssertEqual(revoked["status"] as? String, "openApp")
        XCTAssertGreaterThan(vault.locks, 0)
    }
    @MainActor func testStepTimeoutOriginChangeAndSingleUse() async {
        for changedOrigin in [false, true] {
            let vault = WebVaultFake()
            var date = Date()
            let service = SafariWebVaultSession(vault: vault, now: { date })
            func request(_ action: String) -> [String: Any] { ["url": "https://example.com", "tab": 1, "action": action] }
            _ = await service.respond(request("unlock"))
            var fill = request("fill"); fill["item"] = "item"
            let step = await service.respond(fill)
            XCTAssertEqual(step["status"] as? String, "step")
            var answer = request("step"); answer["session"] = step["session"]
            if changedOrigin { answer["url"] = "https://other.example" }
            else { date.addTimeInterval(11) }
            let result = await service.respond(answer)
            XCTAssertEqual(result["status"] as? String, "expired")
            let replay = await service.respond(answer)
            XCTAssertEqual(replay["status"] as? String, "expired")
        }
    }
    @MainActor func testRefusalsAndNoSecretInSummary() async throws {
        for reprompt in [0, 1] {
            let vault = WebVaultFake(); vault.reprompt = reprompt; vault.unreadable = reprompt == 0
            vault.hasPartialVault = true
            let service = SafariWebVaultSession(vault: vault, now: { Date() })
            let listing = await service.respond(["url": "https://example.com", "tab": 1, "action": "unlock"])
            let encoded = try JSONSerialization.data(withJSONObject: listing)
            XCTAssertFalse(String(decoding: encoded, as: UTF8.self).contains("never-display-this-secret"))
            let result = await service.respond(["url": "https://example.com", "tab": 1, "action": "fill", "item": "item"])
            XCTAssertEqual(result["status"] as? String, "refused")
        }
    }
    func testMessageBoundsAndUnknownFields() {
        XCTAssertNil(WebVaultRequest(["action": "list", "url": "https://example.com", "tab": 1, "password": "x"]))
        XCTAssertNil(WebVaultRequest(["action": "fill", "url": "https://example.com", "tab": 1, "item": String(repeating: "x", count: 129)]))
    }
}


extension SafariWebExtensionTests {
    func testManifestLeastPrivilege() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        let data = try Data(contentsOf: root.appendingPathComponent("SafariExtension/Resources/manifest.json"))
        let manifest = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertEqual(Set(try XCTUnwrap(manifest["permissions"] as? [String])), Set(["nativeMessaging", "activeTab", "scripting"]))
        XCTAssertNil(manifest["host_permissions"])
        XCTAssertNil(manifest["content_scripts"])
        XCTAssertNil(manifest["background"])
    }

    /// One damaged item elsewhere in the vault must not disable filling for the others.
    @MainActor func testPartialVaultStillFillsReadableLogins() async {
        let vault = WebVaultFake(); vault.hasPartialVault = true
        let service = SafariWebVaultSession(vault: vault, now: { Date() })
        _ = await service.respond(["url": "https://example.com", "tab": 1, "action": "unlock"])
        let result = await service.respond(["url": "https://example.com", "tab": 1, "action": "fill", "item": "item"])
        XCTAssertEqual(result["status"] as? String, "step")
    }
}
