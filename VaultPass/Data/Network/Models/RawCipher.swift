import Foundation

// MARK: - RawCipher

/// Wire-format model for a single cipher (vault item) returned by the Bitwarden
/// `/sync` API endpoint.
///
/// All string fields that contain sensitive data are stored as Bitwarden EncStrings
/// (e.g. `"2.<iv_b64>|<ct_b64>|<mac_b64>"`).  Plain-text fields (ids, dates, type
/// integers) are never encrypted.
///
/// Reference: Bitwarden Server API `/api/sync` response body, `Ciphers[]` array.
nonisolated struct RawCipher: Codable {
    let id:             String
    let organizationId: String?
    var folderId:       String?
    /// 1 = Login, 2 = SecureNote, 3 = Card, 4 = Identity, 5 = SSH Key
    /// Reference: Bitwarden server `CipherType` enum (C#), Vaultwarden `CipherType` (Rust),
    /// and Bitwarden web client `CipherType` enum (TypeScript). All three sources agree.
    let type:           Int
    let name:           String          // EncString
    let notes:          String?         // EncString
    var favorite:       Bool
    /// Master-password re-prompt setting. 0 = disabled, 1 = require master password.
    /// Must be round-tripped unchanged on PUT — omitting it silently resets re-prompt
    /// protection for items that have it enabled.
    /// Reference: Bitwarden server `CipherRepromptType` enum (0 = None, 1 = Password).
    let reprompt:       Int?
    let deletedDate:    String?         // ISO-8601 UTC, nil if not deleted
    let creationDate:   String?         // ISO-8601 UTC
    let revisionDate:   String?         // ISO-8601 UTC
    let login:          RawLoginData?
    let card:           RawCardData?
    let identity:       RawIdentityData?
    let secureNote:     RawSecureNoteData?
    let sshKey:         RawSSHKeyData?
    let fields:         [RawField]?
    /// Per-cipher symmetric key wrapped as an EncString. When present, this key encrypts
    /// the cipher's fields instead of the vault-level key. When nil, the vault-level key
    /// is used directly (Bitwarden Security Whitepaper §4 — "Cipher Key Wrapping").
    let key:            String?         // EncString, optional
    /// Collections this cipher is assigned to within its organization.
    /// Defaults to `[]` when absent (personal items, or servers that omit the key).
    let collectionIds:  [String]
    /// Historical password EncStrings remain encrypted and unchanged during edits.
    let passwordHistory: [RawPasswordHistory]?
    /// File attachments belonging to this cipher. Nil when the server returns no
    /// attachments or omits the field entirely; treated as `[]` by `CipherMapper`.
    var attachments:    [AttachmentDTO]?
    /// Every key this model does not name, kept verbatim so a VaultPass save does not erase
    /// what a newer Bitwarden client wrote. Server-computed keys are read but never re-sent
    /// (see `responseOnlyKeys`).
    var unknown: [String: JSONValue] = [:]

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case id, organizationId, folderId, type, name, notes, favorite, reprompt, deletedDate,
             creationDate, revisionDate, login, card, identity, secureNote, sshKey, fields, key,
             collectionIds, passwordHistory, attachments
    }

    /// Computed per user by the server, or legacy duplicates of encrypted data. Echoing them
    /// could let a server prefer a stale copy (`data`) over the edited fields, and they are
    /// plaintext, which the pending-passkey queue rejects.
    static let responseOnlyKeys: Set<String> = [
        "object", "data", "edit", "viewPassword", "permissions", "organizationUseTotp",
        "encryptedFor", "archivedDate"
    ]

    /// Bitwarden `CipherDetailsResponseModel.Edit`; nil when the server did not send it.
    var edit: Bool? { unknown["edit"]?.boolValue ?? unknown["Edit"]?.boolValue }
    /// Bitwarden `CipherDetailsResponseModel.ViewPassword`; nil when the server did not send it.
    var viewPassword: Bool? { unknown["viewPassword"]?.boolValue ?? unknown["ViewPassword"]?.boolValue }
    /// Bitwarden `CipherDetailsResponseModel.ArchivedDate` (ISO-8601 UTC); nil when the item is
    /// not archived or the server has no Archive. Response-only: archiving is its own request.
    var archivedDate: String? { unknown["archivedDate"]?.stringValue ?? unknown["ArchivedDate"]?.stringValue }
    /// Bitwarden `CipherPermissionsResponseModel` (`delete`, `restore`); nil on older servers.
    func permission(_ name: String) -> Bool? {
        guard case .object(let values)? = unknown["permissions"] ?? unknown["Permissions"] else { return nil }
        return values[name]?.boolValue
    }

    /// Custom decoder — all fields use standard decoding except `collectionIds`, which
    /// defaults to `[]` when the key is absent so that personal-item ciphers (which the
    /// server omits the key for) decode without error.
    init(from decoder: Decoder) throws {
        let c          = try decoder.container(keyedBy: CodingKeys.self)
        id             = try c.decode(String.self,                forKey: .id)
        organizationId = try c.decodeIfPresent(String.self,       forKey: .organizationId)
        folderId       = try c.decodeIfPresent(String.self,       forKey: .folderId)
        type           = try c.decode(Int.self,                   forKey: .type)
        name           = try c.decode(String.self,                forKey: .name)
        notes          = try c.decodeIfPresent(String.self,       forKey: .notes)
        favorite       = try c.decode(Bool.self,                  forKey: .favorite)
        reprompt       = try c.decodeIfPresent(Int.self,          forKey: .reprompt)
        deletedDate    = try c.decodeIfPresent(String.self,       forKey: .deletedDate)
        creationDate   = try c.decodeIfPresent(String.self,       forKey: .creationDate)
        revisionDate   = try c.decodeIfPresent(String.self,       forKey: .revisionDate)
        login          = try c.decodeIfPresent(RawLoginData.self,     forKey: .login)
        card           = try c.decodeIfPresent(RawCardData.self,      forKey: .card)
        identity       = try c.decodeIfPresent(RawIdentityData.self,  forKey: .identity)
        secureNote     = try c.decodeIfPresent(RawSecureNoteData.self, forKey: .secureNote)
        sshKey         = try c.decodeIfPresent(RawSSHKeyData.self,    forKey: .sshKey)
        fields         = try c.decodeIfPresent([RawField].self,       forKey: .fields)
        key            = try c.decodeIfPresent(String.self,           forKey: .key)
        // `collectionIds` is absent for personal items; default to [] rather than throwing.
        collectionIds  = (try? c.decode([String].self, forKey: .collectionIds)) ?? []
        passwordHistory = try c.decodeIfPresent([RawPasswordHistory].self, forKey: .passwordHistory)
        attachments    = try c.decodeIfPresent([AttachmentDTO].self,  forKey: .attachments)
        unknown        = try UnknownFields.decode(from: decoder, known: CodingKeys.allCases)
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(id, forKey: .id)
        try c.encodeIfPresent(organizationId, forKey: .organizationId)
        try c.encodeIfPresent(folderId, forKey: .folderId)
        try c.encode(type, forKey: .type)
        try c.encode(name, forKey: .name)
        try c.encodeIfPresent(notes, forKey: .notes)
        try c.encode(favorite, forKey: .favorite)
        try c.encodeIfPresent(reprompt, forKey: .reprompt)
        try c.encodeIfPresent(deletedDate, forKey: .deletedDate)
        try c.encodeIfPresent(creationDate, forKey: .creationDate)
        try c.encodeIfPresent(revisionDate, forKey: .revisionDate)
        try c.encodeIfPresent(login, forKey: .login)
        try c.encodeIfPresent(card, forKey: .card)
        try c.encodeIfPresent(identity, forKey: .identity)
        try c.encodeIfPresent(secureNote, forKey: .secureNote)
        try c.encodeIfPresent(sshKey, forKey: .sshKey)
        try c.encodeIfPresent(fields, forKey: .fields)
        try c.encodeIfPresent(key, forKey: .key)
        try c.encode(collectionIds, forKey: .collectionIds)
        try c.encodeIfPresent(passwordHistory, forKey: .passwordHistory)
        try c.encodeIfPresent(attachments, forKey: .attachments)
        try UnknownFields.encode(unknown.filter { !Self.responseOnlyKeys.contains($0.key) }, to: encoder)
    }

    /// Memberwise init with `collectionIds` defaulted to `[]` so existing call sites
    /// that pre-date this field continue to compile without changes.
    init(id: String, organizationId: String?, folderId: String?, type: Int, name: String,
         notes: String?, favorite: Bool, reprompt: Int?, deletedDate: String?,
         creationDate: String?, revisionDate: String?, login: RawLoginData?,
         card: RawCardData?, identity: RawIdentityData?, secureNote: RawSecureNoteData?,
         sshKey: RawSSHKeyData?, fields: [RawField]?, key: String?,
         collectionIds: [String] = [], attachments: [AttachmentDTO]?,
         passwordHistory: [RawPasswordHistory]? = nil, unknown: [String: JSONValue] = [:]) {
        self.id             = id
        self.organizationId = organizationId
        self.folderId       = folderId
        self.type           = type
        self.name           = name
        self.notes          = notes
        self.favorite       = favorite
        self.reprompt       = reprompt
        self.deletedDate    = deletedDate
        self.creationDate   = creationDate
        self.revisionDate   = revisionDate
        self.login          = login
        self.card           = card
        self.identity       = identity
        self.secureNote     = secureNote
        self.sshKey         = sshKey
        self.fields         = fields
        self.key            = key
        self.collectionIds  = collectionIds
        self.attachments    = attachments
        self.passwordHistory = passwordHistory
        self.unknown        = unknown
    }
}

// MARK: - Unknown field preservation

/// Any JSON value. Used only to carry fields VaultPass does not model through a save unchanged;
/// values written by other clients are never interpreted beyond the flags read above.
nonisolated enum JSONValue: Codable, Equatable, Hashable, Sendable {
    case null
    case bool(Bool)
    case int(Int64)
    case double(Double)
    case string(String)
    case array([JSONValue])
    case object([String: JSONValue])

    var boolValue: Bool? {
        if case .bool(let value) = self { return value }
        return nil
    }

    var stringValue: String? {
        if case .string(let value) = self { return value }
        return nil
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        // Bool before numbers: JSONDecoder refuses to read `true` as a number and `1` as a Bool,
        // so the order only matters for keeping integers exact.
        if c.decodeNil() { self = .null }
        else if let value = try? c.decode(Bool.self) { self = .bool(value) }
        else if let value = try? c.decode(Int64.self) { self = .int(value) }
        else if let value = try? c.decode(Double.self) { self = .double(value) }
        else if let value = try? c.decode(String.self) { self = .string(value) }
        else if let value = try? c.decode([JSONValue].self) { self = .array(value) }
        else { self = .object(try c.decode([String: JSONValue].self)) }
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        switch self {
        case .null: try c.encodeNil()
        case .bool(let value): try c.encode(value)
        case .int(let value): try c.encode(value)
        case .double(let value): try c.encode(value)
        case .string(let value): try c.encode(value)
        case .array(let value): try c.encode(value)
        case .object(let value): try c.encode(value)
        }
    }
}

nonisolated struct AnyCodingKey: CodingKey {
    let stringValue: String
    var intValue: Int? { nil }
    init(_ string: String) { stringValue = string }
    init?(stringValue: String) { self.stringValue = stringValue }
    init?(intValue: Int) { return nil }
}

/// Reads and writes the keys a model does not name. A second keyed container on the same
/// coder shares its object, so known and unknown keys end up in one JSON object.
nonisolated enum UnknownFields {
    static func decode<Key: CodingKey>(from decoder: Decoder, known: [Key]) throws -> [String: JSONValue] {
        let names = Set(known.map(\.stringValue))
        let c = try decoder.container(keyedBy: AnyCodingKey.self)
        var result: [String: JSONValue] = [:]
        for key in c.allKeys where !names.contains(key.stringValue) {
            result[key.stringValue] = try c.decode(JSONValue.self, forKey: key)
        }
        return result
    }

    static func encode(_ values: [String: JSONValue], to encoder: Encoder) throws {
        guard !values.isEmpty else { return }
        var c = encoder.container(keyedBy: AnyCodingKey.self)
        for (key, value) in values { try c.encode(value, forKey: AnyCodingKey(key)) }
    }
}

// MARK: - Login

nonisolated struct RawLoginData: Codable {
    let username: String?       // EncString
    let password: String?       // EncString
    let uris:     [RawURI]?
    let totp:     String?       // EncString
    var fido2Credentials: [RawFido2Credential]? = nil
    var passwordRevisionDate: String? = nil // Plain ISO-8601
    var autofillOnPageLoad: Bool? = nil
    /// Keys a newer client wrote (for example a legacy `uri` copy); re-sent unchanged.
    var unknown: [String: JSONValue] = [:]

    fileprivate enum CodingKeys: String, CodingKey, CaseIterable {
        case username, password, uris, totp, fido2Credentials, passwordRevisionDate, autofillOnPageLoad
    }
}

/// Preserve every EncString verbatim; only relying-party/user summaries are decrypted.
/// In particular, keyValue must never be decrypted for the edit or display flows.
nonisolated struct RawFido2Credential: Codable {
    let credentialId: String?
    let keyType: String?
    let keyAlgorithm: String?
    let keyCurve: String?
    let keyValue: String?
    let rpId: String?
    let userHandle: String?
    let userName: String?
    let counter: String?
    let rpName: String?
    let userDisplayName: String?
    let discoverable: String?
    let creationDate: String? // Plain ISO-8601
    var unknown: [String: JSONValue] = [:]

    fileprivate enum CodingKeys: String, CodingKey, CaseIterable {
        case credentialId, keyType, keyAlgorithm, keyCurve, keyValue, rpId, userHandle, userName,
             counter, rpName, userDisplayName, discoverable, creationDate
    }
}

nonisolated struct RawPasswordHistory: Codable {
    let password: String? // EncString
    let lastUsedDate: String? // Plain ISO-8601
    var unknown: [String: JSONValue] = [:]

    fileprivate enum CodingKeys: String, CodingKey, CaseIterable { case password, lastUsedDate }
}

nonisolated struct RawURI: Codable {
    let uri:   String?          // EncString
    /// Bitwarden `UriMatchType`: 0=domain, 1=host, 2=startsWith, 3=exact, 4=regex, 5=never,
    /// null=default. Unknown future values are kept as sent.
    let match: Int?
    var uriChecksum: String? = nil // EncString
    var unknown: [String: JSONValue] = [:]

    fileprivate enum CodingKeys: String, CodingKey, CaseIterable { case uri, match, uriChecksum }
}

// MARK: - Card

nonisolated struct RawCardData: Codable {
    let cardholderName: String? // EncString
    let brand:          String? // EncString
    let number:         String? // EncString
    let expMonth:       String? // EncString
    let expYear:        String? // EncString
    let code:           String? // EncString
    var unknown: [String: JSONValue] = [:]

    fileprivate enum CodingKeys: String, CodingKey, CaseIterable {
        case cardholderName, brand, number, expMonth, expYear, code
    }
}

// MARK: - Identity

nonisolated struct RawIdentityData: Codable {
    let title:          String? // EncString
    let firstName:      String? // EncString
    let middleName:     String? // EncString
    let lastName:       String? // EncString
    let address1:       String? // EncString
    let address2:       String? // EncString
    let address3:       String? // EncString
    let city:           String? // EncString
    let state:          String? // EncString
    let postalCode:     String? // EncString
    let country:        String? // EncString
    let company:        String? // EncString
    let email:          String? // EncString
    let phone:          String? // EncString
    let ssn:            String? // EncString
    let username:       String? // EncString
    let passportNumber: String? // EncString
    let licenseNumber:  String? // EncString
    var unknown: [String: JSONValue] = [:]

    fileprivate enum CodingKeys: String, CodingKey, CaseIterable {
        case title, firstName, middleName, lastName, address1, address2, address3, city, state,
             postalCode, country, company, email, phone, ssn, username, passportNumber, licenseNumber
    }
}

// MARK: - Secure Note

nonisolated struct RawSecureNoteData: Codable {
    let type: Int   // 0 = Generic
    var unknown: [String: JSONValue] = [:]

    fileprivate enum CodingKeys: String, CodingKey, CaseIterable { case type }
}

// MARK: - SSH Key

nonisolated struct RawSSHKeyData: Codable {
    let privateKey:     String?    // EncString
    let publicKey:      String?    // EncString
    let keyFingerprint: String?    // EncString
    var unknown: [String: JSONValue] = [:]

    fileprivate enum CodingKeys: String, CodingKey, CaseIterable {
        case privateKey, publicKey, keyFingerprint
    }
}

// MARK: - Custom Field

nonisolated struct RawField: Codable {
    /// 0 = text, 1 = hidden, 2 = boolean, 3 = linked
    let type:     Int
    let name:     String?   // EncString
    let value:    String?   // EncString
    let linkedId: Int?
    var unknown: [String: JSONValue] = [:]

    fileprivate enum CodingKeys: String, CodingKey, CaseIterable { case type, name, value, linkedId }
}

// MARK: - Codable with unknown keys
// Written out per type: synthesized Codable cannot carry the extra keys. Declared in
// extensions so each type keeps its memberwise initializer.

nonisolated extension RawLoginData {
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(username: try c.decodeIfPresent(String.self, forKey: .username),
                  password: try c.decodeIfPresent(String.self, forKey: .password),
                  uris: try c.decodeIfPresent([RawURI].self, forKey: .uris),
                  totp: try c.decodeIfPresent(String.self, forKey: .totp),
                  fido2Credentials: try c.decodeIfPresent([RawFido2Credential].self, forKey: .fido2Credentials),
                  passwordRevisionDate: try c.decodeIfPresent(String.self, forKey: .passwordRevisionDate),
                  autofillOnPageLoad: try c.decodeIfPresent(Bool.self, forKey: .autofillOnPageLoad),
                  unknown: try UnknownFields.decode(from: decoder, known: CodingKeys.allCases))
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encodeIfPresent(username, forKey: .username)
        try c.encodeIfPresent(password, forKey: .password)
        try c.encodeIfPresent(uris, forKey: .uris)
        try c.encodeIfPresent(totp, forKey: .totp)
        try c.encodeIfPresent(fido2Credentials, forKey: .fido2Credentials)
        try c.encodeIfPresent(passwordRevisionDate, forKey: .passwordRevisionDate)
        try c.encodeIfPresent(autofillOnPageLoad, forKey: .autofillOnPageLoad)
        try UnknownFields.encode(unknown, to: encoder)
    }
}

nonisolated extension RawFido2Credential {
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        func text(_ key: CodingKeys) throws -> String? { try c.decodeIfPresent(String.self, forKey: key) }
        self.init(credentialId: try text(.credentialId), keyType: try text(.keyType),
                  keyAlgorithm: try text(.keyAlgorithm), keyCurve: try text(.keyCurve),
                  keyValue: try text(.keyValue), rpId: try text(.rpId), userHandle: try text(.userHandle),
                  userName: try text(.userName), counter: try text(.counter), rpName: try text(.rpName),
                  userDisplayName: try text(.userDisplayName), discoverable: try text(.discoverable),
                  creationDate: try text(.creationDate),
                  unknown: try UnknownFields.decode(from: decoder, known: CodingKeys.allCases))
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        let values: [(CodingKeys, String?)] = [
            (.credentialId, credentialId), (.keyType, keyType), (.keyAlgorithm, keyAlgorithm),
            (.keyCurve, keyCurve), (.keyValue, keyValue), (.rpId, rpId), (.userHandle, userHandle),
            (.userName, userName), (.counter, counter), (.rpName, rpName),
            (.userDisplayName, userDisplayName), (.discoverable, discoverable), (.creationDate, creationDate)]
        for (key, value) in values { try c.encodeIfPresent(value, forKey: key) }
        try UnknownFields.encode(unknown, to: encoder)
    }
}

nonisolated extension RawPasswordHistory {
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(password: try c.decodeIfPresent(String.self, forKey: .password),
                  lastUsedDate: try c.decodeIfPresent(String.self, forKey: .lastUsedDate),
                  unknown: try UnknownFields.decode(from: decoder, known: CodingKeys.allCases))
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encodeIfPresent(password, forKey: .password)
        try c.encodeIfPresent(lastUsedDate, forKey: .lastUsedDate)
        try UnknownFields.encode(unknown, to: encoder)
    }
}

nonisolated extension RawURI {
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(uri: try c.decodeIfPresent(String.self, forKey: .uri),
                  match: try c.decodeIfPresent(Int.self, forKey: .match),
                  uriChecksum: try c.decodeIfPresent(String.self, forKey: .uriChecksum),
                  unknown: try UnknownFields.decode(from: decoder, known: CodingKeys.allCases))
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encodeIfPresent(uri, forKey: .uri)
        try c.encodeIfPresent(match, forKey: .match)
        try c.encodeIfPresent(uriChecksum, forKey: .uriChecksum)
        try UnknownFields.encode(unknown, to: encoder)
    }
}

nonisolated extension RawCardData {
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        func text(_ key: CodingKeys) throws -> String? { try c.decodeIfPresent(String.self, forKey: key) }
        self.init(cardholderName: try text(.cardholderName), brand: try text(.brand), number: try text(.number),
                  expMonth: try text(.expMonth), expYear: try text(.expYear), code: try text(.code),
                  unknown: try UnknownFields.decode(from: decoder, known: CodingKeys.allCases))
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        let values: [(CodingKeys, String?)] = [
            (.cardholderName, cardholderName), (.brand, brand), (.number, number),
            (.expMonth, expMonth), (.expYear, expYear), (.code, code)]
        for (key, value) in values { try c.encodeIfPresent(value, forKey: key) }
        try UnknownFields.encode(unknown, to: encoder)
    }
}

nonisolated extension RawIdentityData {
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        func text(_ key: CodingKeys) throws -> String? { try c.decodeIfPresent(String.self, forKey: key) }
        self.init(title: try text(.title), firstName: try text(.firstName), middleName: try text(.middleName),
                  lastName: try text(.lastName), address1: try text(.address1), address2: try text(.address2),
                  address3: try text(.address3), city: try text(.city), state: try text(.state),
                  postalCode: try text(.postalCode), country: try text(.country), company: try text(.company),
                  email: try text(.email), phone: try text(.phone), ssn: try text(.ssn),
                  username: try text(.username), passportNumber: try text(.passportNumber),
                  licenseNumber: try text(.licenseNumber),
                  unknown: try UnknownFields.decode(from: decoder, known: CodingKeys.allCases))
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        let values: [(CodingKeys, String?)] = [
            (.title, title), (.firstName, firstName), (.middleName, middleName), (.lastName, lastName),
            (.address1, address1), (.address2, address2), (.address3, address3), (.city, city),
            (.state, state), (.postalCode, postalCode), (.country, country), (.company, company),
            (.email, email), (.phone, phone), (.ssn, ssn), (.username, username),
            (.passportNumber, passportNumber), (.licenseNumber, licenseNumber)]
        for (key, value) in values { try c.encodeIfPresent(value, forKey: key) }
        try UnknownFields.encode(unknown, to: encoder)
    }
}

nonisolated extension RawSecureNoteData {
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(type: try c.decode(Int.self, forKey: .type),
                  unknown: try UnknownFields.decode(from: decoder, known: CodingKeys.allCases))
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(type, forKey: .type)
        try UnknownFields.encode(unknown, to: encoder)
    }
}

nonisolated extension RawSSHKeyData {
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(privateKey: try c.decodeIfPresent(String.self, forKey: .privateKey),
                  publicKey: try c.decodeIfPresent(String.self, forKey: .publicKey),
                  keyFingerprint: try c.decodeIfPresent(String.self, forKey: .keyFingerprint),
                  unknown: try UnknownFields.decode(from: decoder, known: CodingKeys.allCases))
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encodeIfPresent(privateKey, forKey: .privateKey)
        try c.encodeIfPresent(publicKey, forKey: .publicKey)
        try c.encodeIfPresent(keyFingerprint, forKey: .keyFingerprint)
        try UnknownFields.encode(unknown, to: encoder)
    }
}

nonisolated extension RawField {
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(type: try c.decode(Int.self, forKey: .type),
                  name: try c.decodeIfPresent(String.self, forKey: .name),
                  value: try c.decodeIfPresent(String.self, forKey: .value),
                  linkedId: try c.decodeIfPresent(Int.self, forKey: .linkedId),
                  unknown: try UnknownFields.decode(from: decoder, known: CodingKeys.allCases))
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(type, forKey: .type)
        try c.encodeIfPresent(name, forKey: .name)
        try c.encodeIfPresent(value, forKey: .value)
        try c.encodeIfPresent(linkedId, forKey: .linkedId)
        try UnknownFields.encode(unknown, to: encoder)
    }
}
