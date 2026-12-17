import CryptoKit
import XCTest
@testable import VaultPass

final class PasskeyImportValidatorTests: XCTestCase {
    private let credentialID = Data(repeating: 0xA1, count: 16)

    private func candidate(rpId: String = "Example.COM", handle: Data? = Data([1, 2, 3]),
                           key: PasskeyImportValidator.KeyMaterial?, publicKey: Data? = nil,
                           id: Data? = nil) -> PasskeyImportValidator.Candidate {
        .init(credentialID: id ?? credentialID, rpId: rpId, userHandle: handle, userName: "alice",
              userDisplayName: "Alice", key: key, publicKey: publicKey)
    }

    static func base64URL(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    private func failure(_ value: PasskeyImportValidator.Candidate) -> PasskeyImportValidator.Failure? {
        if case .failure(let failure) = PasskeyImportValidator.validate(value) { return failure }
        return nil
    }

    func testValidPKCS8KeepsUserHandleNormalisesRPAndResetsCounter() throws {
        let key = P256.Signing.PrivateKey()
        let result = PasskeyImportValidator.validate(candidate(key: .pkcs8(key.derRepresentation),
                                                               publicKey: key.publicKey.derRepresentation))
        guard case .success(let credential) = result else { return XCTFail("Expected success") }
        XCTAssertEqual(credential.rpId, "example.com")
        XCTAssertEqual(credential.userHandle, Data([1, 2, 3]))
        XCTAssertEqual(credential.credentialId, credentialID)
        XCTAssertEqual(credential.counter, 0)
        XCTAssertEqual(try credential.withPrivateKey { $0.publicKey.rawRepresentation }, key.publicKey.rawRepresentation)
    }

    func testJWKMustMatchItsOwnPublicPoint() {
        let key = P256.Signing.PrivateKey()
        let other = P256.Signing.PrivateKey()
        func jwk(_ publicKey: P256.Signing.PublicKey) -> [String: Any] {
            let raw = publicKey.rawRepresentation
            return ["kty": "EC", "crv": "P-256", "d": Self.base64URL(key.rawRepresentation),
                    "x": Self.base64URL(raw.prefix(32)), "y": Self.base64URL(raw.suffix(32))]
        }
        XCTAssertNil(failure(candidate(key: .jwk(jwk(key.publicKey)))))
        XCTAssertEqual(failure(candidate(key: .jwk(jwk(other.publicKey)))), .publicKeyMismatch)
    }

    func testMismatchedOrUnreadablePublicKeyIsRefused() {
        let key = P256.Signing.PrivateKey()
        XCTAssertEqual(failure(candidate(key: .pkcs8(key.derRepresentation),
                                         publicKey: P256.Signing.PrivateKey().publicKey.x963Representation)), .publicKeyMismatch)
        XCTAssertEqual(failure(candidate(key: .pkcs8(key.derRepresentation), publicKey: Data([1, 2, 3]))), .publicKeyMismatch)
    }

    func testOnlyP256Signs() {
        XCTAssertEqual(failure(candidate(key: .pkcs8(P384.Signing.PrivateKey().derRepresentation))), .unsupportedKey)
        XCTAssertEqual(failure(candidate(key: .pkcs8(Data([3])))), .unsupportedKey)
        XCTAssertEqual(failure(candidate(key: nil)), .missingPrivateKey)
    }

    func testRelyingPartyHandleAndIDLimits() {
        let key = PasskeyImportValidator.KeyMaterial.pkcs8(P256.Signing.PrivateKey().derRepresentation)
        for rp in ["https://example.com", "example.com/login", "192.168.0.1", "exa mple.com", "-bad.example", "com", ""] {
            XCTAssertEqual(failure(candidate(rpId: rp, key: key)), .invalidRelyingParty, rp)
        }
        XCTAssertNil(failure(candidate(rpId: "localhost", key: key)))
        XCTAssertNil(failure(candidate(rpId: "login.example.co.uk.", key: key)))
        XCTAssertEqual(failure(candidate(handle: Data(), key: key)), .invalidUserHandle)
        XCTAssertEqual(failure(candidate(handle: Data(repeating: 1, count: 65), key: key)), .invalidUserHandle)
        XCTAssertEqual(failure(candidate(handle: nil, key: key)), .invalidUserHandle)
        XCTAssertEqual(failure(candidate(key: key, id: Data())), .invalidCredentialID)
        XCTAssertEqual(failure(candidate(key: key, id: Data(repeating: 1, count: 1_024))), .invalidCredentialID)
    }

    func testPKCS8TextForms() throws {
        let der = P256.Signing.PrivateKey().derRepresentation
        let pem = "-----BEGIN PRIVATE KEY-----\n" + der.base64EncodedString(options: .lineLength64Characters)
            + "\n-----END PRIVATE KEY-----\n"
        XCTAssertEqual(PasskeyImportValidator.pkcs8(fromText: pem), der)
        XCTAssertEqual(PasskeyImportValidator.pkcs8(fromText: der.base64EncodedString()), der)
        XCTAssertEqual(PasskeyImportValidator.pkcs8(fromText: Self.base64URL(der)), der)
    }
}
