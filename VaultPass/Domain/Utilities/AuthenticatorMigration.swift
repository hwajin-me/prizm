import Foundation

// MARK: - AuthenticatorMigration

/// Reads Google Authenticator "Transfer accounts" exports:
/// `otpauth-migration://offline?data=<base64 MigrationPayload>`.
///
/// The payload is a Protocol Buffers message (proto3). Its public schema:
///
/// ```proto
/// message MigrationPayload {
///   repeated OtpParameters otp_parameters = 1;
///   int32 version = 2; int32 batch_size = 3; int32 batch_index = 4; int32 batch_id = 5;
///   message OtpParameters {
///     bytes secret = 1; string name = 2; string issuer = 3;
///     Algorithm algorithm = 4;   // 0 unspecified, 1 SHA1, 2 SHA256, 3 SHA512, 4 MD5
///     DigitCount digits = 5;     // 0 unspecified, 1 six, 2 eight
///     OtpType type = 6;          // 0 unspecified, 1 HOTP, 2 TOTP
///     int64 counter = 7;
///   }
/// }
/// ```
///
/// Security goal: the export carries every shared secret of the user's authenticator, and the
/// link may come from anywhere (a screenshot, a pasted string). The reader is therefore strict
/// and bounded: the link and decoded payload have fixed size limits, every length prefix is
/// checked against the bytes that remain, varints are limited to 10 bytes, nesting is limited
/// to the one known message level, and unknown fields are skipped by wire type. Secrets are
/// turned into `otpauth://totp` URIs in memory only; nothing here logs or persists.
///
/// Intentionally NOT done: HOTP (counter-based) and MD5 accounts are counted and explained,
/// not imported — VaultPass's codes are time-based, and MD5 is not part of RFC 6238.
nonisolated enum AuthenticatorMigration {

    /// A single Google Authenticator QR code holds about ten accounts, well under this.
    static let maxLinkLength = 16 * 1_024
    static let maxPayloadBytes = 12 * 1_024
    /// Generous bound on accounts per payload; exports split into batches long before this.
    static let maxAccounts = 200
    /// HMAC keys longer than this are not real authenticator secrets.
    static let maxSecretBytes = 512
    static let maxTextBytes = 1_024

    static func isMigrationLink(_ text: String) -> Bool {
        text.trimmingCharacters(in: .whitespacesAndNewlines).lowercased().hasPrefix("otpauth-migration://")
    }

    /// Parses one export link (one QR code of a possibly multi-part export).
    static func parse(_ link: String) throws -> AuthenticatorMigrationBatch {
        let trimmed = link.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.utf8.count <= maxLinkLength else { throw AuthenticatorMigrationError.tooLarge }
        guard isMigrationLink(trimmed),
              let components = URLComponents(string: trimmed),
              components.host?.lowercased() == "offline",
              let encoded = components.queryItems?.first(where: { $0.name == "data" })?.value,
              !encoded.isEmpty
        else { throw AuthenticatorMigrationError.notMigrationLink }
        let payload = try decodeBase64(encoded)
        return try parsePayload(payload)
    }

    /// Standard or URL-safe base64, padded or not. `URLComponents` already undid percent-encoding;
    /// a "+" that a sender failed to escape arrives as a space, so spaces map back to "+".
    static func decodeBase64(_ text: String) throws -> [UInt8] {
        var normalized = text.replacingOccurrences(of: " ", with: "+")
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let remainder = normalized.count % 4
        if remainder == 1 { throw AuthenticatorMigrationError.invalidData }
        if remainder > 0 { normalized += String(repeating: "=", count: 4 - remainder) }
        guard normalized.count / 4 * 3 <= maxPayloadBytes + 3 else { throw AuthenticatorMigrationError.tooLarge }
        guard let data = Data(base64Encoded: normalized) else { throw AuthenticatorMigrationError.invalidData }
        guard data.count <= maxPayloadBytes else { throw AuthenticatorMigrationError.tooLarge }
        return [UInt8](data)
    }

    static func parsePayload(_ bytes: [UInt8]) throws -> AuthenticatorMigrationBatch {
        guard bytes.count <= maxPayloadBytes else { throw AuthenticatorMigrationError.tooLarge }
        var reader = ProtobufReader(bytes: bytes[...])
        var batch = AuthenticatorMigrationBatch()
        var parameterCount = 0
        while !reader.isAtEnd {
            let (field, wire) = try reader.readTag()
            switch (field, wire) {
            case (1, .lengthDelimited):
                parameterCount += 1
                guard parameterCount <= maxAccounts else { throw AuthenticatorMigrationError.tooLarge }
                let message = try reader.readLengthDelimited()
                batch.add(try parseParameters(message), position: parameterCount)
            case (2, .varint): batch.version = try reader.readInt32()
            case (3, .varint): batch.batchSize = try reader.readInt32()
            case (4, .varint): batch.batchIndex = try reader.readInt32()
            case (5, .varint): batch.batchID = try reader.readInt32()
            default: try reader.skip(wire)
            }
        }
        guard batch.batchSize >= 0, batch.batchIndex >= 0,
              batch.batchSize == 0 || batch.batchIndex < batch.batchSize
        else { throw AuthenticatorMigrationError.invalidData }
        return batch
    }

    private static func parseParameters(_ bytes: ArraySlice<UInt8>) throws -> RawParameters {
        var reader = ProtobufReader(bytes: bytes)
        var raw = RawParameters()
        while !reader.isAtEnd {
            let (field, wire) = try reader.readTag()
            switch (field, wire) {
            case (1, .lengthDelimited):
                let secret = try reader.readLengthDelimited()
                guard secret.count <= maxSecretBytes else { throw AuthenticatorMigrationError.invalidData }
                raw.secret = [UInt8](secret)
            case (2, .lengthDelimited): raw.name = try text(reader.readLengthDelimited())
            case (3, .lengthDelimited): raw.issuer = try text(reader.readLengthDelimited())
            case (4, .varint): raw.algorithm = try reader.readVarint()
            case (5, .varint): raw.digits = try reader.readVarint()
            case (6, .varint): raw.type = try reader.readVarint()
            case (7, .varint): _ = try reader.readVarint()   // HOTP counter; HOTP is not imported.
            default: try reader.skip(wire)
            }
        }
        return raw
    }

    private static func text(_ bytes: ArraySlice<UInt8>) throws -> String {
        guard bytes.count <= maxTextBytes, let value = String(bytes: bytes, encoding: .utf8)
        else { throw AuthenticatorMigrationError.invalidData }
        return value.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// Fields of one `OtpParameters` message before validation.
    nonisolated struct RawParameters {
        var secret: [UInt8] = []
        var name = ""
        var issuer = ""
        var algorithm: UInt64 = 0
        var digits: UInt64 = 0
        var type: UInt64 = 0
    }

    // MARK: Base32 (RFC 4648 §6) — the otpauth `secret` parameter encoding

    static func base32(_ bytes: [UInt8]) -> String {
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
        var output = ""
        var buffer: UInt32 = 0
        var bits = 0
        for byte in bytes {
            buffer = (buffer << 8) | UInt32(byte)
            bits += 8
            while bits >= 5 {
                output.append(alphabet[Int((buffer >> UInt32(bits - 5)) & 0x1F)])
                bits -= 5
            }
            buffer &= (1 << UInt32(bits)) - 1
        }
        if bits > 0 { output.append(alphabet[Int((buffer << UInt32(5 - bits)) & 0x1F)]) }
        return output
    }
}

// MARK: - Results

nonisolated enum AuthenticatorMigrationError: Error, Equatable, LocalizedError {
    case notMigrationLink
    case invalidData
    case tooLarge

    var errorDescription: String? {
        switch self {
        case .notMigrationLink: "This is not a Google Authenticator export."
        case .invalidData: "This Google Authenticator export is damaged or incomplete. Export the accounts again."
        case .tooLarge: "This export is larger than a Google Authenticator QR code can be."
        }
    }
}

/// One importable account. `uri` contains the shared secret: keep it in memory only.
nonisolated struct AuthenticatorMigrationAccount: Equatable, Identifiable, Sendable {
    /// Position inside the export; stable for one parse, never derived from the secret.
    let id: Int
    let issuer: String?
    let account: String?
    let uri: String

    var title: String {
        switch (issuer, account) {
        case let (issuer?, account?): "\(issuer) (\(account))"
        case let (issuer?, nil): issuer
        case let (nil, account?): account
        case (nil, nil): "Unnamed account"
        }
    }
}

nonisolated struct AuthenticatorMigrationBatch: Equatable, Sendable {
    var accounts: [AuthenticatorMigrationAccount] = []
    /// Counter-based (HOTP) accounts, which VaultPass cannot generate codes for.
    var skippedCounterBased = 0
    /// MD5, unknown algorithms or digit counts, empty secrets.
    var skippedUnsupported = 0
    var version: Int32 = 0
    var batchSize: Int32 = 0
    var batchIndex: Int32 = 0
    var batchID: Int32 = 0

    /// "Part 2 of 3" when the export was split over several QR codes.
    var partLabel: String? {
        batchSize > 1 ? "Part \(batchIndex + 1) of \(batchSize)" : nil
    }

    /// Why some accounts are missing, or nil when every account was readable.
    var skippedSummary: String? {
        var parts: [String] = []
        if skippedCounterBased > 0 {
            parts.append(skippedCounterBased == 1
                ? "1 counter-based account was skipped; VaultPass supports time-based codes only."
                : "\(skippedCounterBased) counter-based accounts were skipped; VaultPass supports time-based codes only.")
        }
        if skippedUnsupported > 0 {
            parts.append(skippedUnsupported == 1
                ? "1 account uses a setting VaultPass does not support (such as MD5) and was skipped."
                : "\(skippedUnsupported) accounts use settings VaultPass does not support (such as MD5) and were skipped.")
        }
        return parts.isEmpty ? nil : parts.joined(separator: " ")
    }

    mutating func add(_ raw: AuthenticatorMigration.RawParameters, position: Int) {
        // OtpType: 1 HOTP, 2 TOTP; unspecified exports from older versions are time-based.
        if raw.type == 1 { skippedCounterBased += 1; return }
        guard raw.type == 0 || raw.type == 2, !raw.secret.isEmpty else { skippedUnsupported += 1; return }
        let algorithm: String
        switch raw.algorithm {
        case 0, 1: algorithm = "SHA1"
        case 2: algorithm = "SHA256"
        case 3: algorithm = "SHA512"
        default: skippedUnsupported += 1; return   // 4 = MD5, or unknown
        }
        let digits: Int
        switch raw.digits {
        case 0, 1: digits = 6
        case 2: digits = 8
        default: skippedUnsupported += 1; return
        }
        let issuer = raw.issuer.isEmpty ? nil : raw.issuer
        // Authenticator often stores the name as "Issuer:account"; keep only the account part.
        var account = raw.name
        if let issuer, account.hasPrefix(issuer + ":") {
            account = String(account.dropFirst(issuer.count + 1)).trimmingCharacters(in: .whitespaces)
        }
        let label = issuer.map { "\($0):\(account)" } ?? account
        var components = URLComponents()
        components.scheme = "otpauth"
        components.host = "totp"
        // A "/" would start a new path segment and change the label.
        components.path = "/" + label.replacingOccurrences(of: "/", with: "-")
        components.queryItems = [URLQueryItem(name: "secret", value: AuthenticatorMigration.base32(raw.secret))]
            + (issuer.map { [URLQueryItem(name: "issuer", value: $0)] } ?? [])
            + [URLQueryItem(name: "algorithm", value: algorithm),
               URLQueryItem(name: "digits", value: String(digits)),
               URLQueryItem(name: "period", value: "30")]
        guard let uri = components.string, (try? TOTPSeedParser.parse(uri)) != nil else {
            skippedUnsupported += 1
            return
        }
        accounts.append(AuthenticatorMigrationAccount(id: position, issuer: issuer,
                                                      account: account.isEmpty ? nil : account, uri: uri))
    }
}

// MARK: - ProtobufReader

/// Minimal, bounds-checked reader for the protobuf wire format
/// (https://protobuf.dev/programming-guides/encoding/). Reads only what the migration payload
/// needs; groups (wire types 3 and 4) are rejected because proto3 never emits them.
nonisolated struct ProtobufReader {
    nonisolated enum WireType: UInt64 {
        case varint = 0
        case fixed64 = 1
        case lengthDelimited = 2
        case startGroup = 3
        case endGroup = 4
        case fixed32 = 5
    }

    private let bytes: ArraySlice<UInt8>
    private var index: ArraySlice<UInt8>.Index

    init(bytes: ArraySlice<UInt8>) {
        self.bytes = bytes
        self.index = bytes.startIndex
    }

    var isAtEnd: Bool { index >= bytes.endIndex }

    mutating func readVarint() throws -> UInt64 {
        var result: UInt64 = 0
        for shift in stride(from: UInt64(0), to: 70, by: 7) {
            guard index < bytes.endIndex else { throw AuthenticatorMigrationError.invalidData }
            let byte = bytes[index]
            index += 1
            // The tenth byte may only carry the top bit of a 64-bit value.
            if shift == 63, byte > 1 { throw AuthenticatorMigrationError.invalidData }
            result |= UInt64(byte & 0x7F) << shift
            if byte & 0x80 == 0 { return result }
        }
        throw AuthenticatorMigrationError.invalidData
    }

    mutating func readInt32() throws -> Int32 {
        // Negative int32 values are sign-extended to 64 bits on the wire.
        Int32(truncatingIfNeeded: Int64(bitPattern: try readVarint()))
    }

    mutating func readTag() throws -> (field: UInt64, wire: WireType) {
        let key = try readVarint()
        let field = key >> 3
        guard field > 0, let wire = WireType(rawValue: key & 0x7) else { throw AuthenticatorMigrationError.invalidData }
        return (field, wire)
    }

    mutating func readLengthDelimited() throws -> ArraySlice<UInt8> {
        let length = try readVarint()
        let remaining = UInt64(bytes.endIndex - index)
        guard length <= remaining else { throw AuthenticatorMigrationError.invalidData }
        let end = index + Int(length)
        defer { index = end }
        return bytes[index..<end]
    }

    mutating func skip(_ wire: WireType) throws {
        switch wire {
        case .varint: _ = try readVarint()
        case .lengthDelimited: _ = try readLengthDelimited()
        case .fixed64: try advance(8)
        case .fixed32: try advance(4)
        case .startGroup, .endGroup: throw AuthenticatorMigrationError.invalidData
        }
    }

    private mutating func advance(_ count: Int) throws {
        guard bytes.endIndex - index >= count else { throw AuthenticatorMigrationError.invalidData }
        index += count
    }
}
