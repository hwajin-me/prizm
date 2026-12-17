import Foundation

/// Pure fallback selection. Callers render custom icons first and send websites only
/// through FaviconLoader, whose privacy policy remains authoritative.
nonisolated enum ItemAutomaticIcon: Equatable {
    case website(String)
    case text(String)
    case symbol(String)

    static func choose(type: ItemType, websites: [String] = [], name: String,
                       brand: String? = nil, symbol: String? = nil) -> Self {
        for website in websites {
            let trimmed = website.trimmingCharacters(in: .whitespacesAndNewlines)
            let candidate = trimmed.contains(":") ? trimmed : "https://" + trimmed
            guard let url = URL(string: candidate),
                  let scheme = url.scheme?.lowercased(), ["https", "http"].contains(scheme),
                  let host = url.host, !host.isEmpty else { continue }
            return .website(host)
        }
        if type == .card, let brand = brand?.trimmingCharacters(in: .whitespacesAndNewlines), !brand.isEmpty {
            return .text(String(brand.prefix(16)).uppercased())
        }
        if type == .identity {
            let initials = name.split(whereSeparator: { $0.isWhitespace }).prefix(2).compactMap(\.first)
            if !initials.isEmpty { return .text(String(initials).uppercased()) }
        }
        return .symbol(symbol ?? type.sfSymbol)
    }
}
