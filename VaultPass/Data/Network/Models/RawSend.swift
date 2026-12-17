import Foundation

/// Bitwarden Send wire contract. Only encrypted name/text/file name and the wrapped seed
/// are sent; the fragment seed is never included in a request. Type 0 is Text, 1 is File.
///
/// `password` is write-only from our side: the server answers with its own hash of the
/// client hash, so a fetched value must never be echoed back (it would become the new
/// password). Requests therefore carry `password` only when the user sets a new one.
///
/// Fields this type does not model (for example `emails` and `authType`, which restrict who
/// may open a Send, and anything the server adds later) are kept verbatim in `extraFields`
/// and written back under the same names and shapes. An edit therefore never drops an access
/// restriction: the server may treat a missing value as "remove".
nonisolated struct RawSend: Codable, Sendable {
    var id: String?
    var accessId: String?
    var type: Int = 0
    var name: String
    var notes: String?
    var key: String
    var text: Text?
    var file: File?
    var deletionDate: String
    var expirationDate: String?
    var maxAccessCount: Int?
    var accessCount: Int?
    var password: String?
    var disabled: Bool? = false
    var hideEmail: Bool? = true
    var revisionDate: String?
    /// Only sent with `POST /api/sends/file/v2`: encrypted byte length announced before upload.
    var fileLength: Int?
    /// Every member of the JSON object that is not one of the properties above, unchanged.
    var extraFields: [String: SendJSONValue] = [:]

    nonisolated struct Text: Codable, Sendable {
        var text: String
        var hidden = false
    }

    /// `fileName` is an EncString under the Send key; `size` arrives as a string or number.
    nonisolated struct File: Codable, Sendable {
        var id: String?
        var fileName: String
        var size: String?
        var sizeName: String?

        init(id: String? = nil, fileName: String, size: String? = nil, sizeName: String? = nil) {
            self.id = id
            self.fileName = fileName
            self.size = size
            self.sizeName = sizeName
        }

        init(from decoder: Decoder) throws {
            let container = try decoder.container(keyedBy: CodingKeys.self)
            id = try container.decodeIfPresent(String.self, forKey: .id)
            fileName = try container.decode(String.self, forKey: .fileName)
            if let text = try? container.decodeIfPresent(String.self, forKey: .size) {
                size = text
            } else {
                size = try container.decodeIfPresent(Int64.self, forKey: .size).map(String.init)
            }
            sizeName = try container.decodeIfPresent(String.self, forKey: .sizeName)
        }
    }
}

// MARK: - Lossless coding

nonisolated extension RawSend {
    /// The modelled members. `extraFields` holds every other key.
    nonisolated enum CodingKeys: String, CodingKey, CaseIterable {
        case id, accessId, type, name, notes, key, text, file, deletionDate, expirationDate
        case maxAccessCount, accessCount, password, disabled, hideEmail, revisionDate, fileLength
    }

    /// Server-generated members that mean nothing in a request and are never echoed back.
    static let responseOnlyFields: Set<String> = ["object"]

    /// Declared in an extension so the memberwise initializer stays available.
    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.init(type: try container.decodeIfPresent(Int.self, forKey: .type) ?? 0,
                  name: try container.decode(String.self, forKey: .name),
                  key: try container.decode(String.self, forKey: .key),
                  deletionDate: try container.decode(String.self, forKey: .deletionDate))
        id = try container.decodeIfPresent(String.self, forKey: .id)
        accessId = try container.decodeIfPresent(String.self, forKey: .accessId)
        notes = try container.decodeIfPresent(String.self, forKey: .notes)
        text = try container.decodeIfPresent(Text.self, forKey: .text)
        file = try container.decodeIfPresent(File.self, forKey: .file)
        expirationDate = try container.decodeIfPresent(String.self, forKey: .expirationDate)
        maxAccessCount = try container.decodeIfPresent(Int.self, forKey: .maxAccessCount)
        accessCount = try container.decodeIfPresent(Int.self, forKey: .accessCount)
        password = try container.decodeIfPresent(String.self, forKey: .password)
        disabled = try container.decodeIfPresent(Bool.self, forKey: .disabled)
        hideEmail = try container.decodeIfPresent(Bool.self, forKey: .hideEmail)
        revisionDate = try container.decodeIfPresent(String.self, forKey: .revisionDate)
        fileLength = try container.decodeIfPresent(Int.self, forKey: .fileLength)

        let known = Set(CodingKeys.allCases.map(\.stringValue))
        let all = try decoder.container(keyedBy: SendJSONKey.self)
        var extras: [String: SendJSONValue] = [:]
        for key in all.allKeys where !known.contains(key.stringValue) {
            extras[key.stringValue] = try all.decode(SendJSONValue.self, forKey: key)
        }
        extraFields = extras
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encodeIfPresent(id, forKey: .id)
        try container.encodeIfPresent(accessId, forKey: .accessId)
        try container.encode(type, forKey: .type)
        try container.encode(name, forKey: .name)
        try container.encodeIfPresent(notes, forKey: .notes)
        try container.encode(key, forKey: .key)
        try container.encodeIfPresent(text, forKey: .text)
        try container.encodeIfPresent(file, forKey: .file)
        try container.encode(deletionDate, forKey: .deletionDate)
        try container.encodeIfPresent(expirationDate, forKey: .expirationDate)
        try container.encodeIfPresent(maxAccessCount, forKey: .maxAccessCount)
        try container.encodeIfPresent(accessCount, forKey: .accessCount)
        try container.encodeIfPresent(password, forKey: .password)
        try container.encodeIfPresent(disabled, forKey: .disabled)
        try container.encodeIfPresent(hideEmail, forKey: .hideEmail)
        try container.encodeIfPresent(revisionDate, forKey: .revisionDate)
        try container.encodeIfPresent(fileLength, forKey: .fileLength)

        let known = Set(CodingKeys.allCases.map(\.stringValue))
        var extras = encoder.container(keyedBy: SendJSONKey.self)
        for (name, value) in extraFields where !known.contains(name) {
            try extras.encode(value, forKey: SendJSONKey(name))
        }
    }
}

nonisolated struct SendJSONKey: CodingKey {
    let stringValue: String
    var intValue: Int? { nil }
    init(_ string: String) { stringValue = string }
    init?(stringValue: String) { self.stringValue = stringValue }
    init?(intValue: Int) { return nil }
}

/// Any JSON value, kept with its original type so it can be written back unchanged.
/// Integers stay integers (`authType: 1` is not rewritten as `1.0`).
nonisolated enum SendJSONValue: Codable, Sendable, Equatable {
    case null
    case bool(Bool)
    case int(Int64)
    case double(Double)
    case string(String)
    case array([SendJSONValue])
    case object([String: SendJSONValue])

    init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if container.decodeNil() { self = .null }
        else if let value = try? container.decode(Bool.self) { self = .bool(value) }
        else if let value = try? container.decode(Int64.self) { self = .int(value) }
        else if let value = try? container.decode(Double.self) { self = .double(value) }
        else if let value = try? container.decode(String.self) { self = .string(value) }
        else if let value = try? container.decode([SendJSONValue].self) { self = .array(value) }
        else { self = .object(try container.decode([String: SendJSONValue].self)) }
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .null: try container.encodeNil()
        case .bool(let value): try container.encode(value)
        case .int(let value): try container.encode(value)
        case .double(let value): try container.encode(value)
        case .string(let value): try container.encode(value)
        case .array(let value): try container.encode(value)
        case .object(let value): try container.encode(value)
        }
    }

    var isNull: Bool { self == .null }
}

nonisolated struct SendListResponse: Decodable {
    let data: [RawSend]
}

/// Response of `POST /api/sends/file/v2` and `GET /api/sends/{id}/file/{fileId}`.
/// `fileUploadType` 0 = direct to the API, 1 = Azure signed URL.
nonisolated struct SendFileUploadResponse: Decodable, Sendable {
    let url: String
    let fileUploadType: Int
    let sendResponse: RawSend?
}

/// Response of `POST /api/sends/{accessId}/access/file/{fileId}`.
nonisolated struct SendFileDownloadResponse: Decodable, Sendable {
    let id: String?
    let url: String
}
