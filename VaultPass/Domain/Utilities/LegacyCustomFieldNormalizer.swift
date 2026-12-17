import Foundation

nonisolated enum LegacyCustomFieldNormalizer {
    struct Result: Equatable, Sendable { var value: String; var kind: CustomFieldKind? }
    /// Only exact importer shapes are recognized. Arbitrary user JSON is preserved.
    static func normalize(_ value: String) -> Result {
        guard let data = value.data(using: .utf8),
              let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return Result(value: value, kind: nil)
        }
        let keys = Set(object.keys)
        if keys == ["email_address", "provider"], object["provider"] is NSNull,
           let email = object["email_address"] as? String {
            return Result(value: email, kind: .email)
        }
        if keys == ["street", "city", "state", "zip", "country"],
           object.values.allSatisfy({ $0 is String || $0 is NSNull }) {
            return Result(value: ["street", "city", "state", "zip", "country"].compactMap { object[$0] as? String }
                .filter { !$0.isEmpty }.joined(separator: "\n"), kind: .address)
        }
        if keys == ["date"], let seconds = object["date"] as? NSNumber,
           String(cString: seconds.objCType) != "c", seconds.doubleValue.isFinite, abs(seconds.doubleValue) < 253402300800 {
            let formatter = DateFormatter(); formatter.locale = Locale(identifier: "en_US_POSIX")
            formatter.timeZone = TimeZone(secondsFromGMT: 0); formatter.dateFormat = "yyyy-MM-dd"
            return Result(value: formatter.string(from: Date(timeIntervalSince1970: seconds.doubleValue)), kind: .date)
        }
        return Result(value: value, kind: nil)
    }
}
