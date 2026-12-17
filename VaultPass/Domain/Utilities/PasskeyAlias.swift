import Foundation

/// Local display metadata only. A nil value is a retained removal tombstone.
nonisolated struct PasskeyAlias: Codable, Equatable, Sendable {
    var value: String?
    var modifiedAt: Date
    var writer: String

    static let limit = 256
    static func normalized(_ value: String) -> String? {
        let trimmed = String(value.trimmingCharacters(in: .whitespacesAndNewlines).prefix(64))
        return trimmed.isEmpty ? nil : trimmed
    }
    static func bounded(_ entries: [String: Self]) -> [String: Self] {
        let valid = entries.filter { $0.key.count == 64 && $0.key.allSatisfy(\.isHexDigit) }
        // Over the limit, drop removal markers before names and older entries before newer ones;
        // the key breaks ties so every device keeps the same set.
        let kept = valid.sorted { a, b in
            if (a.value.value == nil) != (b.value.value == nil) { return a.value.value != nil }
            if a.value.modifiedAt != b.value.modifiedAt { return a.value.modifiedAt > b.value.modifiedAt }
            return a.key < b.key
        }.prefix(limit)
        return Dictionary(uniqueKeysWithValues: kept.map { key, entry in
            var entry = entry
            entry.value = entry.value.flatMap(normalized)
            entry.writer = String(entry.writer.prefix(64))
            return (key, entry)
        })
    }
    static func merge(_ local: [String: Self], _ remote: [String: Self]) -> [String: Self] {
        bounded(local.merging(remote) { a, b in
            if a.modifiedAt != b.modifiedAt { return a.modifiedAt > b.modifiedAt ? a : b }
            if a.writer != b.writer { return a.writer > b.writer ? a : b }
            return (a.value ?? "") > (b.value ?? "") ? a : b
        })
    }
}

/// One malformed entry must not erase unrelated display names from an older payload.
nonisolated struct DecodedPasskeyAlias: Decodable {
    let value: PasskeyAlias?
    init(from decoder: Decoder) throws { value = try? PasskeyAlias(from: decoder) }
}
