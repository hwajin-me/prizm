import Foundation
import CoreFoundation

nonisolated enum SafariJSON: Equatable, Sendable {
    case null
    case bool(Bool)
    case number(Double)
    case string(String)
    case array([SafariJSON])
    case object([String: SafariJSON])

    var string: String? { if case .string(let value) = self { value } else { nil } }
    var bool: Bool? { if case .bool(let value) = self { value } else { nil } }
    var number: Double? { if case .number(let value) = self { value } else { nil } }
    var array: [SafariJSON]? { if case .array(let value) = self { value } else { nil } }
    var object: [String: SafariJSON]? { if case .object(let value) = self { value } else { nil } }

    /// From Foundation property-list/JSON objects (`NSNumber` booleans stay booleans).
    /// Unsupported values (dates, data, cycles past `depth`) yield nil.
    /// What one conversion may consume; untrusted input that exceeds it is rejected whole.
    struct Budget: Sendable {
        var nodes: Int
        var characters: Int
    }

    init?(foundation value: Any, depth: Int = 32) {
        var budget = Budget(nodes: .max, characters: .max)
        self.init(foundation: value, depth: depth, budget: &budget)
    }

    init?(foundation value: Any, depth: Int, budget: inout Budget) {
        budget.nodes -= 1
        guard depth > 0, budget.nodes >= 0 else { return nil }
        switch value {
        case is NSNull: self = .null
        case let number as NSNumber:
            guard number.doubleValue.isFinite, abs(number.doubleValue) <= 9_007_199_254_740_991 else { return nil }
            self = CFGetTypeID(number) == CFBooleanGetTypeID() ? .bool(number.boolValue) : .number(number.doubleValue)
        case let text as String:
            budget.characters -= text.utf16.count
            guard budget.characters >= 0 else { return nil }
            self = .string(text)
        case let list as [Any]:
            guard list.count <= budget.nodes else { return nil }
            var items: [SafariJSON] = []
            items.reserveCapacity(list.count)
            for element in list {
                guard let item = SafariJSON(foundation: element, depth: depth - 1, budget: &budget) else { return nil }
                items.append(item)
            }
            self = .array(items)
        case let map as [String: Any]:
            guard map.count <= budget.nodes else { return nil }
            var items: [String: SafariJSON] = [:]
            for (key, element) in map {
                budget.characters -= key.utf16.count
                guard budget.characters >= 0, let item = SafariJSON(foundation: element, depth: depth - 1, budget: &budget) else { return nil }
                items[key] = item
            }
            self = .object(items)
        default: return nil
        }
    }

    /// For `dispatchMessageToScript(withName:userInfo:)`.
    var foundation: Any {
        switch self {
        case .null: NSNull()
        case .bool(let value): value
        case .number(let value): value
        case .string(let value): value
        case .array(let values): values.map(\.foundation)
        case .object(let values): values.mapValues(\.foundation)
        }
    }
}

