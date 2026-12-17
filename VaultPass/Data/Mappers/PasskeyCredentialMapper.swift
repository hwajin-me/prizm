import Foundation
import CryptoKit

/// Bitwarden wire compatibility stays in Data; effective (unwrapped item) keys are
/// required, never blindly use vault keys. Existing RawFido2Credential stays immutable.
nonisolated struct PasskeyCredentialMapper {
    /// Goal: protect every credential field with authenticated EncStrings; Bitwarden
    /// cipher format §4 and RFC 5208 §5. CryptoKit DER is PKCS#8, base64url without padding.
    /// Bitwarden UUID credential IDs use the 16 bytes in RFC 9562 display order, with
    /// hyphens (no .NET mixed-endian byte swapping). creationDate alone is plaintext.
    func encrypt(_ credential: any PasskeyCredential, keys: CryptoKeys) throws -> RawFido2Credential {
        guard let stored = credential as? CryptoKitPasskeyCredential, !stored.credentialId.isEmpty else {
            throw PasskeyError.invalidStoredCredential
        }
        let keyValue = try stored.withPrivateKey { key in
            var der = key.derRepresentation
            defer { der.wipe() }
            var encoded = Self.base64URLData(der)
            defer { encoded.wipe() }
            return try EncString.encrypt(data: encoded, keys: keys).toString()
        }
        func enc(_ value: String) throws -> String { try EncString.encrypt(data: Data(value.utf8), keys: keys).toString() }
        return try RawFido2Credential(credentialId: enc(stored.credentialId.count == 16 ? Self.guid(stored.credentialId)
            : "b64." + String(decoding: Self.base64URLData(stored.credentialId), as: UTF8.self)), keyType: enc("public-key"),
            keyAlgorithm: enc("ECDSA"), keyCurve: enc("P-256"), keyValue: keyValue, rpId: enc(stored.rpId),
            userHandle: enc(String(decoding: Self.base64URLData(stored.userHandle), as: UTF8.self)),
            userName: enc(stored.userName), counter: enc(String(stored.counter)), rpName: enc(stored.rpId),
            userDisplayName: enc(stored.userDisplayName), discoverable: enc(stored.discoverable ? "true" : "false"),
            creationDate: ISO8601DateFormatter().string(from: Date()))
    }

    /// Goal: reject corrupt/unsupported metadata before signing; WebAuthn L3 §6.3.3.
    /// keyValue is intentionally NOT decrypted here, only by withPrivateKey while signing.
    func credential(from raw: RawFido2Credential, keys: CryptoKeys) throws -> any PasskeyCredential {
        func dec(_ value: String?) throws -> String {
            guard let value else { throw PasskeyError.invalidStoredCredential }
            var data = try EncString(string: value).decrypt(keys: keys)
            defer { data.wipe() }
            guard let text = String(data: data, encoding: .utf8) else { throw PasskeyError.invalidStoredCredential }
            return text
        }
        guard try dec(raw.keyType) == "public-key", try dec(raw.keyAlgorithm) == "ECDSA",
              try dec(raw.keyCurve) == "P-256", let encryptedKey = raw.keyValue,
              let counter = UInt32(try dec(raw.counter)),
              let handle = Self.decodeBase64URL(try dec(raw.userHandle)), (1...64).contains(handle.count) else {
            throw PasskeyError.invalidStoredCredential
        }
        let id = try credentialID(from: raw, keys: keys)
        let discoverable = try dec(raw.discoverable)
        guard discoverable == "true" || discoverable == "false" else { throw PasskeyError.invalidStoredCredential }
        let rpId = try dec(raw.rpId)
        guard !rpId.isEmpty else { throw PasskeyError.invalidStoredCredential }
        return try CryptoKitPasskeyCredential(id: id, rpId: rpId, userHandle: handle,
            userName: dec(raw.userName), userDisplayName: dec(raw.userDisplayName), counter: counter,
            discoverable: discoverable == "true", encryptedKey: encryptedKey, keys: keys)
    }

    /// Read only the identifier when locating a counter target; unrelated metadata stays opaque.
    func credentialID(from raw: RawFido2Credential, keys: CryptoKeys) throws -> Data {
        guard let encrypted = raw.credentialId else { throw PasskeyError.invalidStoredCredential }
        var data = try EncString(string: encrypted).decrypt(keys: keys)
        defer { data.wipe() }
        guard let identifier = String(data: data, encoding: .utf8) else { throw PasskeyError.invalidStoredCredential }
        if let uuid = UUID(uuidString: identifier) {
            var bytes = uuid.uuid
            return withUnsafeBytes(of: &bytes) { Data($0) }
        }
        let encoded = identifier.hasPrefix("b64.") ? String(identifier.dropFirst(4)) : identifier
        guard let id = Self.decodeBase64URL(encoded), !id.isEmpty else { throw PasskeyError.invalidStoredCredential }
        return id
    }

    /// Goal: update only signCount, preserving all other encrypted wire bytes;
    /// WebAuthn L3 §6.1.1. Caller must serialize assertion + persistence per credential.
    func replacingCounter(in raw: RawFido2Credential, with counter: UInt32, keys: CryptoKeys) throws -> RawFido2Credential {
        let encrypted = try EncString.encrypt(data: Data(String(counter).utf8), keys: keys).toString()
        return RawFido2Credential(credentialId: raw.credentialId, keyType: raw.keyType, keyAlgorithm: raw.keyAlgorithm,
            keyCurve: raw.keyCurve, keyValue: raw.keyValue, rpId: raw.rpId, userHandle: raw.userHandle,
            userName: raw.userName, counter: encrypted, rpName: raw.rpName, userDisplayName: raw.userDisplayName,
            discoverable: raw.discoverable, creationDate: raw.creationDate, unknown: raw.unknown)
    }

    static func decodeBase64URL(_ value: String) -> Data? { decodeBase64URL(Data(value.utf8)) }

    /// RFC 4648 §5 decoding only; no secret-bearing immutable String intermediate.
    static func decodeBase64URL(_ value: Data) -> Data? {
        guard value.allSatisfy({ (65...90).contains($0) || (97...122).contains($0)
            || (48...57).contains($0) || $0 == 45 || $0 == 95 || $0 == 61 }) else { return nil }
        var standard = value
        for i in standard.indices {
            if standard[i] == 45 { standard[i] = 43 }
            else if standard[i] == 95 { standard[i] = 47 }
        }
        defer { standard.wipe() }
        while standard.count % 4 != 0 { standard.append(61) }
        return Data(base64Encoded: standard)
    }

    /// RFC 4648 §5 encoding only; mutable buffers can be wiped by the caller.
    private static func base64URLData(_ value: Data) -> Data {
        var encoded = value.base64EncodedData()
        for i in encoded.indices {
            if encoded[i] == 43 { encoded[i] = 45 }
            else if encoded[i] == 47 { encoded[i] = 95 }
        }
        while encoded.last == 61 { encoded.removeLast() }
        return encoded
    }

    private static func guid(_ id: Data) -> String {
        let hex = id.map { String(format: "%02x", $0) }
        return [hex[0..<4], hex[4..<6], hex[6..<8], hex[8..<10], hex[10..<16]]
            .map { $0.joined() }.joined(separator: "-")
    }
}
