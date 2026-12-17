import CryptoKit
import Foundation

/// Checks a received passkey before VaultPass stores it, whatever the source (Credential Exchange
/// or an export file).
///
/// - Security goal: never store a passkey that cannot sign, that belongs to a different key
///   than the one the source described, or that is bound to a malformed relying party. A
///   broken passkey is worse than none: the site would still offer it and every sign-in fails.
/// - Algorithm: WebAuthn ES256 only (COSE -7, ECDSA P-256 with SHA-256; WebAuthn L3 §5.8.5,
///   RFC 9053 §2.1), the only kind VaultPass's authenticator signs with. The private key must load
///   as a CryptoKit `P256.Signing.PrivateKey` from PKCS#8 DER (RFC 5208 §5, RFC 5915), PEM of
///   that, or a JWK (RFC 7517/7518 §6.2). Public data, when given, must equal the public key
///   CryptoKit derives from the private key.
/// - Limits from WebAuthn L3: credential ID 1…1023 bytes (§4 "Credential ID"; VaultPass itself
///   makes 16-byte IDs), user handle 1…64 bytes (§5.4.3), RP ID a valid domain (§4 "RP ID").
/// - Intentionally NOT done: the signature counter is reset to 0 rather than copied. A synced
///   passkey reports 0 (WebAuthn §6.1.1) and a copied non-zero value would be compared by the
///   site against the source authenticator's own counter.
nonisolated enum PasskeyImportValidator {
    nonisolated enum Failure: Error, Equatable {
        case missingPrivateKey
        case unsupportedKey
        case publicKeyMismatch
        case invalidRelyingParty
        case invalidCredentialID
        case invalidUserHandle

        var reason: String {
            switch self {
            case .missingPrivateKey: "The passkey's private key was not included, so it cannot sign in"
            case .unsupportedKey: "The passkey is not a P-256 (ES256) key VaultPass can use"
            case .publicKeyMismatch: "The passkey's private key does not match its public key"
            case .invalidRelyingParty: "The passkey's website identifier is not a valid domain"
            case .invalidCredentialID: "The passkey's credential ID is missing or malformed"
            case .invalidUserHandle: "The passkey's user handle is missing or malformed"
            }
        }
    }

    /// Private key material as a source may carry it.
    nonisolated enum KeyMaterial {
        case pkcs8(Data)
        case jwk([String: Any])
    }

    nonisolated struct Candidate {
        var credentialID: Data
        var rpId: String
        var userHandle: Data?
        var userName: String
        var userDisplayName: String
        var key: KeyMaterial?
        /// SPKI DER, X9.63 uncompressed point, or nil when the source gives none.
        var publicKey: Data?
    }

    static func validate(_ candidate: Candidate) -> Result<CryptoKitPasskeyCredential, Failure> {
        guard (1...1023).contains(candidate.credentialID.count) else { return .failure(.invalidCredentialID) }
        guard let rpId = normalizedRelyingParty(candidate.rpId) else { return .failure(.invalidRelyingParty) }
        guard let handle = candidate.userHandle, (1...64).contains(handle.count) else { return .failure(.invalidUserHandle) }
        guard let material = candidate.key else { return .failure(.missingPrivateKey) }
        let key: P256.Signing.PrivateKey
        var expectedPublic = candidate.publicKey.flatMap { parsePublicKey($0) }
        if candidate.publicKey != nil, expectedPublic == nil { return .failure(.publicKeyMismatch) }
        switch material {
        case .pkcs8(let der):
            guard let loaded = try? P256.Signing.PrivateKey(derRepresentation: der) else { return .failure(.unsupportedKey) }
            key = loaded
        case .jwk(let jwk):
            guard jwk["kty"] as? String == "EC", jwk["crv"] as? String == "P-256",
                  (jwk["alg"] as? String).map({ $0 == "ES256" }) ?? true,
                  let d = (jwk["d"] as? String).flatMap({ PasskeyCredentialMapper.decodeBase64URL($0) }), d.count == 32,
                  let loaded = try? P256.Signing.PrivateKey(rawRepresentation: d) else { return .failure(.unsupportedKey) }
            key = loaded
            if let x = (jwk["x"] as? String).flatMap({ PasskeyCredentialMapper.decodeBase64URL($0) }),
               let y = (jwk["y"] as? String).flatMap({ PasskeyCredentialMapper.decodeBase64URL($0) }) {
                guard x.count == 32, y.count == 32,
                      let stated = try? P256.Signing.PublicKey(rawRepresentation: x + y) else { return .failure(.publicKeyMismatch) }
                if let other = expectedPublic, other.x963Representation != stated.x963Representation {
                    return .failure(.publicKeyMismatch)
                }
                expectedPublic = stated
            }
        }
        if let expectedPublic, expectedPublic.x963Representation != key.publicKey.x963Representation {
            return .failure(.publicKeyMismatch)
        }
        return .success(CryptoKitPasskeyCredential(id: candidate.credentialID, rpId: rpId, userHandle: handle,
            userName: candidate.userName, userDisplayName: candidate.userDisplayName,
            counter: 0, discoverable: true, key: key))
    }

    /// A WebAuthn RP ID is a registrable domain or "localhost": no scheme, port, path, IP
    /// literal or empty label. Returns it lowercased; nil when it is not one.
    static func normalizedRelyingParty(_ raw: String) -> String? {
        var value = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if value.hasSuffix(".") { value.removeLast() }
        guard (1...253).contains(value.utf8.count) else { return nil }
        if value == "localhost" { return value }
        let labels = value.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2,
              labels.allSatisfy({ label in
                  (1...63).contains(label.utf8.count) && !label.hasPrefix("-") && !label.hasSuffix("-")
                      && label.allSatisfy { $0.isLetter || $0.isNumber || $0 == "-" }
              }),
              // An all-numeric last label means an IPv4 literal, never a domain.
              !(labels.last?.allSatisfy(\.isNumber) ?? true) else { return nil }
        return value
    }

    /// Decodes a private key given as base64, base64url or PEM text of PKCS#8 DER.
    static func pkcs8(fromText text: String) -> Data? {
        var body = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if body.hasPrefix("-----BEGIN") {
            let lines = body.split(whereSeparator: \.isNewline).filter { !$0.hasPrefix("-----") }
            body = lines.joined()
        }
        body = String(body.filter { !$0.isWhitespace })
        if let data = Data(base64Encoded: body) { return data }
        return PasskeyCredentialMapper.decodeBase64URL(body)
    }

    private static func parsePublicKey(_ data: Data) -> P256.Signing.PublicKey? {
        (try? P256.Signing.PublicKey(derRepresentation: data)) ?? (try? P256.Signing.PublicKey(x963Representation: data))
    }
}
