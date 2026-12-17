import XCTest
@testable import VaultPass

@MainActor
final class SSOTests: XCTestCase {
    func testRFC7636Challenge() {
        XCTAssertEqual(SSOPKCE.challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
                       "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
    }
    func testRandomVerifier() throws {
        let verifier = try SSOPKCE.random()
        XCTAssertEqual(verifier.count, 64)
        XCTAssertTrue(verifier.allSatisfy { $0.isLetter || $0.isNumber || $0 == "-" || $0 == "_" })
        XCTAssertNotEqual(verifier, try SSOPKCE.random())
    }
    func testCallbackRejectsStateAndDuplicateParameters() throws {
        XCTAssertThrowsError(try SSORequest.code(from: URL(string: "bitwarden://sso-callback?code=secret&state=wrong")!, state: "expected"))
        XCTAssertThrowsError(try SSORequest.code(from: URL(string: "bitwarden://sso-callback?code=a&code=b&state=s")!, state: "s"))
        XCTAssertEqual(try SSORequest.code(from: URL(string: "bitwarden://sso-callback?code=a%2Bb&state=s")!, state: "s"), "a+b")
    }
    func testAuthorizeEncoding() throws {
        let url = try SSORequest.authorize(identity: URL(string: "https://example.org/identity")!, identifier: "a+b & c", token: "x&y", state: "s", challenge: "c", clientID: "desktop")
        let items = URLComponents(url: url, resolvingAgainstBaseURL: false)!.queryItems!
        XCTAssertEqual(items.first { $0.name == "domain_hint" }?.value, "a+b & c")
        XCTAssertEqual(items.first { $0.name == "ssoToken" }?.value, "x&y")
        XCTAssertEqual(items.first { $0.name == "redirect_uri" }?.value, "bitwarden://sso-callback")
    }
    func testTokenRequestFields() {
        let params = VaultPassAPIClientImpl.ssoTokenParameters(code: "a+b&c", verifier: "verifier", deviceIdentifier: "device")
        XCTAssertEqual(params["grant_type"], "authorization_code")
        XCTAssertEqual(params["code"], "a+b&c")
        XCTAssertEqual(params["code_verifier"], "verifier")
        XCTAssertEqual(params["redirect_uri"], SSORequest.redirect)
        XCTAssertEqual(params["deviceIdentifier"], "device")
        XCTAssertNil(params["password"])
    }
    func testUnsupportedDecryption() throws {
        XCTAssertThrowsError(try SSODecryptionPolicy.validate(["Key": "encrypted", "KeyConnectorUrl": "https://example.org"]))
        XCTAssertThrowsError(try SSODecryptionPolicy.validate(["Key": "encrypted", "UserDecryptionOptions": ["HasMasterPassword": false]]))
        XCTAssertThrowsError(try SSODecryptionPolicy.validate(["Key": "encrypted", "UserDecryptionOptions": ["TrustedDeviceOption": [:]]]))
        XCTAssertThrowsError(try SSODecryptionPolicy.validate([:]))
        XCTAssertNoThrow(try SSODecryptionPolicy.validate(["Key": "encrypted"]))
    }
    func testErrorsDoNotEchoSecrets() {
        for error in [SSOError.cancelled, .invalidCallback, .unsupportedDecryption, .unavailable] {
            XCTAssertFalse(error.localizedDescription.contains("secret"))
        }
    }
}
