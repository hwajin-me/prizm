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
        // Names and removal markers have separate room. A marker dropped to make space for a name
        // would let an offline device bring the removed name back. The newest entries win and the
        // key breaks ties, so every device keeps the same set.
        let newestFirst = valid.sorted { a, b in
            a.value.modifiedAt != b.value.modifiedAt ? a.value.modifiedAt > b.value.modifiedAt : a.key < b.key
        }
        let kept = newestFirst.filter { $0.value.value != nil }.prefix(limit)
            + newestFirst.filter { $0.value.value == nil }.prefix(limit)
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
