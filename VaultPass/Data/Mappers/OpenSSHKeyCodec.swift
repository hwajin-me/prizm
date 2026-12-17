import CryptoKit
import Foundation

/// Moves SSH private keys between the OpenSSH container that VaultPass and Bitwarden store and the
/// PKCS#8 DER that the FIDO Credential Exchange Format carries (CXF `SSHKey.privateKey`).
///
/// - Security goal: carry the same key across formats without changing it. Every key is
///   loaded through CryptoKit, and the public key CryptoKit derives must equal the one stored
///   in the container, so a corrupt or mismatched key is refused rather than half-converted.
///   This type only reads and writes container framing; it implements no cryptography.
/// - Specs: OpenSSH `PROTOCOL.key` (openssh-key-v1), RFC 4251 §5 (string, uint32, mpint),
///   RFC 8709 §4 (ssh-ed25519), RFC 5656 §3.1 (ecdsa-sha2-nistp*), RFC 8410 §7 (Ed25519 in
///   PKCS#8), RFC 5208 §5 / RFC 5915 (EC keys in PKCS#8, produced by CryptoKit).
/// - Intentionally NOT supported (callers report these as not converted): RSA and DSA keys,
///   containers protected by a passphrase (cipher other than "none"), and security-key types
///   (`sk-*`), because each needs code this project has not vetted.
nonisolated enum OpenSSHKeyCodec {
    nonisolated struct Exportable: Equatable {
        /// SSH key type name, for example `ssh-ed25519`.
        let keyType: String
        let pkcs8: Data
        let comment: String?
    }

    nonisolated struct Imported: Equatable {
        /// `-----BEGIN OPENSSH PRIVATE KEY-----` text, unencrypted, as Bitwarden stores it.
        let privateKey: String
        /// `type base64 [comment]`, the authorized_keys form.
        let publicKey: String
    }

    private static let magic = Array("openssh-key-v1".utf8) + [0]
    private static let pemBegin = "-----BEGIN OPENSSH PRIVATE KEY-----"
    private static let pemEnd = "-----END OPENSSH PRIVATE KEY-----"
    /// RFC 8410 §7: SEQUENCE { INTEGER 0, SEQUENCE { OID 1.3.101.112 }, OCTET STRING { OCTET STRING (32) } }.
    private static let ed25519PKCS8Prefix: [UInt8] = [0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
                                                       0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]

    nonisolated private enum Curve: String, CaseIterable {
        case p256 = "nistp256", p384 = "nistp384", p521 = "nistp521"
        var keyType: String { "ecdsa-sha2-" + rawValue }
        var scalarLength: Int {
            switch self {
            case .p256: return 32
            case .p384: return 48
            case .p521: return 66
            }
        }
    }

    // MARK: - OpenSSH → PKCS#8

    static func exportable(privateKey text: String) -> Exportable? {
        guard let begin = text.range(of: pemBegin),
              let end = text.range(of: pemEnd, range: begin.upperBound..<text.endIndex) else { return nil }
        let body = String(text[begin.upperBound..<end.lowerBound].filter { !$0.isWhitespace })
        guard let decoded = Data(base64Encoded: body) else { return nil }
        var outer = Reader([UInt8](decoded))
        defer { outer.wipe() }
        guard outer.bytes(magic.count) == magic,
              outer.text() == "none", outer.text() == "none", outer.data()?.isEmpty == true,
              outer.uint32() == 1, outer.data() != nil, let privateBlock = outer.data() else { return nil }
        var inner = Reader(privateBlock)
        defer { inner.wipe() }
        guard let check = inner.uint32(), inner.uint32() == check, let type = inner.text() else { return nil }
        if type == "ssh-ed25519" {
            guard let publicKey = inner.data(), publicKey.count == 32,
                  let secret = inner.data(), secret.count == 64, Array(secret.suffix(32)) == publicKey,
                  let comment = inner.text(),
                  let key = try? Curve25519.Signing.PrivateKey(rawRepresentation: Data(secret.prefix(32))),
                  Array(key.publicKey.rawRepresentation) == publicKey else { return nil }
            var pkcs8 = Data(ed25519PKCS8Prefix)
            pkcs8.append(key.rawRepresentation)
            return Exportable(keyType: type, pkcs8: pkcs8, comment: comment.isEmpty ? nil : comment)
        }
        guard let curve = Curve.allCases.first(where: { $0.keyType == type }),
              inner.text() == curve.rawValue, let point = inner.data(), let scalar = inner.mpint(),
              scalar.count <= curve.scalarLength, let comment = inner.text() else { return nil }
        let padded = Data(repeating: 0, count: curve.scalarLength - scalar.count) + Data(scalar)
        guard let key = ecKey(curve, raw: padded), key.point == Data(point) else { return nil }
        return Exportable(keyType: type, pkcs8: key.der, comment: comment.isEmpty ? nil : comment)
    }

    // MARK: - PKCS#8 → OpenSSH

    static func imported(keyType: String, pkcs8: Data, comment: String?) -> Imported? {
        let comment = comment ?? ""
        let publicBlob: [UInt8]
        var privateFields: [UInt8]
        if keyType == "ssh-ed25519" {
            let bytes = [UInt8](pkcs8)
            guard bytes.count == ed25519PKCS8Prefix.count + 32, Array(bytes.prefix(ed25519PKCS8Prefix.count)) == ed25519PKCS8Prefix,
                  let key = try? Curve25519.Signing.PrivateKey(rawRepresentation: Data(bytes.suffix(32))) else { return nil }
            let publicKey = [UInt8](key.publicKey.rawRepresentation)
            publicBlob = string(keyType) + string(publicKey)
            privateFields = string(keyType) + string(publicKey) + string([UInt8](key.rawRepresentation) + publicKey)
        } else if let curve = Curve.allCases.first(where: { $0.keyType == keyType }),
                  let key = ecComponents(curve, pkcs8: pkcs8) {
            publicBlob = string(keyType) + string(curve.rawValue) + string(key.point)
            privateFields = string(keyType) + string(curve.rawValue) + string(key.point) + mpint(key.scalar)
        } else {
            return nil
        }
        // An unencrypted container still carries a check value; OpenSSH writes a random one.
        let check = UInt32.random(in: .min ... .max)
        var block = uint32(check) + uint32(check) + privateFields + string(comment)
        privateFields.resetAll()
        var pad: UInt8 = 1
        while block.count % 8 != 0 { block.append(pad); pad += 1 }
        var container = magic + string("none") + string("none") + string([UInt8]()) + uint32(1)
            + string(publicBlob) + string(block)
        block.resetAll()
        let encoded = Data(container).base64EncodedString()
        container.resetAll()
        let lines = stride(from: 0, to: encoded.count, by: 70).map { offset -> String in
            let start = encoded.index(encoded.startIndex, offsetBy: offset)
            let stop = encoded.index(start, offsetBy: min(70, encoded.count - offset))
            return String(encoded[start..<stop])
        }
        let privateText = ([pemBegin] + lines + [pemEnd]).joined(separator: "\n") + "\n"
        let publicText = keyType + " " + Data(publicBlob).base64EncodedString() + (comment.isEmpty ? "" : " " + comment)
        return Imported(privateKey: privateText, publicKey: publicText)
    }

    // MARK: - CryptoKit bridges

    /// PKCS#8 DER and uncompressed point (SEC1 §2.3.3) for a raw private scalar.
    private static func ecKey(_ curve: Curve, raw: Data) -> (der: Data, point: Data)? {
        switch curve {
        case .p256:
            guard let key = try? P256.Signing.PrivateKey(rawRepresentation: raw) else { return nil }
            return (key.derRepresentation, key.publicKey.x963Representation)
        case .p384:
            guard let key = try? P384.Signing.PrivateKey(rawRepresentation: raw) else { return nil }
            return (key.derRepresentation, key.publicKey.x963Representation)
        case .p521:
            guard let key = try? P521.Signing.PrivateKey(rawRepresentation: raw) else { return nil }
            return (key.derRepresentation, key.publicKey.x963Representation)
        }
    }

    /// Uncompressed point and raw private scalar from PKCS#8 DER.
    private static func ecComponents(_ curve: Curve, pkcs8: Data) -> (point: [UInt8], scalar: [UInt8])? {
        switch curve {
        case .p256:
            guard let key = try? P256.Signing.PrivateKey(derRepresentation: pkcs8) else { return nil }
            return ([UInt8](key.publicKey.x963Representation), [UInt8](key.rawRepresentation))
        case .p384:
            guard let key = try? P384.Signing.PrivateKey(derRepresentation: pkcs8) else { return nil }
            return ([UInt8](key.publicKey.x963Representation), [UInt8](key.rawRepresentation))
        case .p521:
            guard let key = try? P521.Signing.PrivateKey(derRepresentation: pkcs8) else { return nil }
            return ([UInt8](key.publicKey.x963Representation), [UInt8](key.rawRepresentation))
        }
    }

    // MARK: - RFC 4251 §5 encoding

    private static func uint32(_ value: UInt32) -> [UInt8] {
        [UInt8(value >> 24 & 0xff), UInt8(value >> 16 & 0xff), UInt8(value >> 8 & 0xff), UInt8(value & 0xff)]
    }

    private static func string(_ bytes: [UInt8]) -> [UInt8] { uint32(UInt32(bytes.count)) + bytes }
    private static func string(_ text: String) -> [UInt8] { string(Array(text.utf8)) }

    /// Positive mpint: big-endian, no redundant leading zeros, a 0x00 prefix when the top bit is set.
    private static func mpint(_ magnitude: [UInt8]) -> [UInt8] {
        var bytes = Array(magnitude.drop(while: { $0 == 0 }))
        if let first = bytes.first, first & 0x80 != 0 { bytes.insert(0, at: 0) }
        return string(bytes)
    }

    nonisolated private struct Reader {
        private var buffer: [UInt8]
        private var offset = 0
        init(_ bytes: [UInt8]) { buffer = bytes }

        mutating func bytes(_ count: Int) -> [UInt8]? {
            guard count >= 0, offset + count <= buffer.count else { return nil }
            defer { offset += count }
            return Array(buffer[offset..<offset + count])
        }

        mutating func uint32() -> UInt32? {
            guard let raw = bytes(4) else { return nil }
            return raw.reduce(0) { $0 << 8 | UInt32($1) }
        }

        mutating func data() -> [UInt8]? {
            guard let length = uint32(), length <= UInt32(Int32.max) else { return nil }
            return bytes(Int(length))
        }

        mutating func text() -> String? { data().flatMap { String(bytes: $0, encoding: .utf8) } }

        /// Positive mpint magnitude without its sign byte; negative values are refused.
        mutating func mpint() -> [UInt8]? {
            guard let raw = data() else { return nil }
            if let first = raw.first, first & 0x80 != 0 { return nil }
            return Array(raw.drop(while: { $0 == 0 }))
        }

        mutating func wipe() { buffer.resetAll() }
    }
}

nonisolated private extension Array where Element == UInt8 {
    /// Best effort: zeroes this buffer. Copies made by the runtime or CryptoKit are out of reach.
    mutating func resetAll() {
        for index in indices { self[index] = 0 }
    }
}
