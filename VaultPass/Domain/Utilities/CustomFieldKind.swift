import Foundation

/// Rich presentation semantics; wire values remain ordinary Bitwarden strings.
nonisolated enum CustomFieldKind: String, CaseIterable, Sendable, Hashable {
    case text, multiline, password, oneTimePassword, email, phone, url, date, monthYear
    case number, currency, percentage, postalCode, nationalID, creditCard, pin
    case securityQuestion, address, country, choice, toggle

    var displayName: String {
        switch self {
        case .multiline: "Multiline Text"
        case .oneTimePassword: "One-Time Password"
        case .monthYear: "Month / Year"
        case .postalCode: "Postal Code"
        case .nationalID: "SSN / National ID"
        case .creditCard: "Credit Card Number"
        case .securityQuestion: "Security Question"
        case .url: "URL"
        case .pin: "PIN"
        default: rawValue.prefix(1).uppercased() + rawValue.dropFirst()
        }
    }
    var symbol: String {
        switch self {
        case .password, .pin, .nationalID: "lock"
        case .email: "envelope"
        case .phone: "phone"
        case .url: "link"
        case .date, .monthYear: "calendar"
        case .currency, .creditCard: "creditcard"
        case .toggle: "checkmark.square"
        case .country, .address, .postalCode: "globe"
        case .oneTimePassword: "timer"
        default: "textformat"
        }
    }
    var storageType: CustomFieldType {
        switch self {
        case .password, .oneTimePassword, .nationalID, .creditCard, .pin, .securityQuestion: .hidden
        case .toggle: .boolean
        default: .text
        }
    }
    static func fallback(_ type: CustomFieldType) -> Self {
        type == .hidden ? .password : (type == .boolean ? .toggle : .text)
    }
    func canonical(_ value: String) -> String {
        switch self {
        case .creditCard, .pin: return value.allSatisfy { $0.isASCII && ($0.isNumber || $0 == " " || $0 == "-") } ? value.filter(\.isNumber) : value
        case .nationalID: return value.allSatisfy({ $0.isNumber || $0 == "-" || $0 == " " }) ? value.filter(\.isNumber) : value
        case .phone:
            guard let phone = PhoneNumber(parsing: value) else { return value }
            return (phone.e164 ?? phone.national) + (phone.extensionNumber.map { " ext " + $0 } ?? "")
        default: return value
        }
    }
    func validationMessage(_ value: String, country: String? = nil) -> String? {
        guard !value.isEmpty else { return nil }
        let valid: Bool
        switch self {
        case .email: valid = value.range(of: "^[^@\\s]+@[^@\\s]+$", options: .regularExpression) != nil
        case .url: valid = !value.contains(where: \.isWhitespace) && URL(string: value)?.scheme != nil
        case .date: valid = Self.isoDate(value) != nil
        case .monthYear: valid = Self.isoDate(value + "-01") != nil
        case .number, .percentage: valid = Self.decimal(value) != nil
        case .currency:
            let parts = value.split(separator: " ")
            valid = parts.count == 2 && Self.decimal(String(parts[0])) != nil && Locale.commonISOCurrencyCodes.contains(String(parts[1]))
        case .phone: valid = PhoneNumber(parsing: value) != nil
        case .creditCard: valid = value.allSatisfy { $0.isNumber || $0 == " " || $0 == "-" } && (12...19).contains(canonical(value).count)
        case .pin: valid = value.allSatisfy { $0.isASCII && $0.isNumber }
        case .postalCode:
            let patterns = ["KR": "^[0-9]{5}$", "US": "^[0-9]{5}(-?[0-9]{4})?$", "JP": "^[0-9]{3}-?[0-9]{4}$", "CA": "^[A-Za-z][0-9][A-Za-z] ?[0-9][A-Za-z][0-9]$", "GB": "^[A-Za-z]{1,2}[0-9][A-Za-z0-9]? ?[0-9][A-Za-z]{2}$"]
            valid = country.flatMap { patterns[$0] }.map { value.range(of: $0, options: .regularExpression) != nil } ?? true
        case .nationalID:
            let patterns = ["US": "^[0-9]{3}-?[0-9]{2}-?[0-9]{4}$", "KR": "^[0-9]{6}-?[0-9]{7}$"]
            valid = country.flatMap { patterns[$0] }.map { value.replacingOccurrences(of: " ", with: "").range(of: $0, options: .regularExpression) != nil } ?? true
        case .securityQuestion:
            let parts = value.split(separator: "\n", maxSplits: 1, omittingEmptySubsequences: false)
            valid = parts.count == 2 && parts.allSatisfy { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
        case .toggle: valid = value == "true" || value == "false"
        case .oneTimePassword: valid = (try? TOTPSeedParser.parse(value)) != nil
        default: valid = true
        }
        return valid ? nil : "Enter a valid \(displayName.lowercased())."
    }
    func formatted(_ value: String, locale: Locale = .current, country: String? = nil) -> String {
        switch self {
        case .date:
            guard let date = Self.isoDate(value) else { return value }
            let formatter = DateFormatter(); formatter.locale = locale; formatter.timeZone = TimeZone(secondsFromGMT: 0)
            formatter.dateStyle = .medium
            return formatter.string(from: date)
        case .monthYear:
            guard Self.isoDate(value + "-01") != nil else { return value }
            let formatter = DateFormatter(); formatter.locale = locale; formatter.timeZone = TimeZone(secondsFromGMT: 0)
            formatter.setLocalizedDateFormatFromTemplate("yMMMM")
            return Self.isoDate(value + "-01").map { formatter.string(from: $0) } ?? value
        case .currency:
            let parts = value.split(separator: " ")
            guard parts.count == 2, let amount = Self.decimal(String(parts[0])) else { return value }
            let formatter = NumberFormatter(); formatter.locale = locale; formatter.numberStyle = .currency; formatter.currencyCode = String(parts[1])
            return formatter.string(from: NSDecimalNumber(decimal: amount)) ?? value
        case .creditCard:
            let digits = canonical(value)
            guard validationMessage(value) == nil else { return value }
            if digits.count == 15, digits.hasPrefix("34") || digits.hasPrefix("37") {
                return String(digits.prefix(4)) + " " + String(digits.dropFirst(4).prefix(6)) + " " + digits.suffix(5)
            }
            return stride(from: 0, to: digits.count, by: 4).map { String(digits.dropFirst($0).prefix(4)) }.joined(separator: " ")
        case .nationalID:
            let digits = canonical(value)
            if country == "US", digits.count == 9 { return String(digits.prefix(3)) + "-" + String(digits.dropFirst(3).prefix(2)) + "-" + String(digits.suffix(4)) }
            if country == "KR", digits.count == 13 { return String(digits.prefix(6)) + "-" + String(digits.suffix(7)) }
            return value
        case .postalCode:
            let compact = value.filter { !$0.isWhitespace }.uppercased()
            if country == "US", compact.count == 9, compact.allSatisfy(\.isNumber) { return String(compact.prefix(5)) + "-" + compact.suffix(4) }
            if country == "JP", compact.count == 7, compact.allSatisfy(\.isNumber) { return String(compact.prefix(3)) + "-" + compact.suffix(4) }
            if country == "CA", compact.range(of: "^[A-Z][0-9][A-Z][0-9][A-Z][0-9]$", options: .regularExpression) != nil { return String(compact.prefix(3)) + " " + compact.suffix(3) }
            if country == "GB", compact.range(of: "^[A-Z]{1,2}[0-9][A-Z0-9]?[0-9][A-Z]{2}$", options: .regularExpression) != nil { return String(compact.dropLast(3)) + " " + compact.suffix(3) }
            return value
        case .phone: return PhoneNumber(parsing: value)?.formatted ?? value
        case .country: return CountryRegion.display(value).text
        case .number, .percentage:
            guard let amount = Self.decimal(value) else { return value }
            let formatter = NumberFormatter(); formatter.locale = locale
            formatter.numberStyle = self == .percentage ? .percent : .decimal
            formatter.multiplier = 1; formatter.maximumFractionDigits = 38
            return formatter.string(from: NSDecimalNumber(decimal: amount)) ?? value
        default: return value
        }
    }
    func cardBrand(_ value: String) -> String? {
        let digits = canonical(value)
        guard self == .creditCard, validationMessage(value) == nil else { return nil }
        if digits.hasPrefix("4") { return "Visa" }
        if digits.hasPrefix("34") || digits.hasPrefix("37") { return "American Express" }
        if let prefix = Int(digits.prefix(2)), (51...55).contains(prefix) { return "Mastercard" }
        if let prefix = Int(digits.prefix(4)), (2221...2720).contains(prefix) { return "Mastercard" }
        if digits.hasPrefix("6011") || digits.hasPrefix("65") { return "Discover" }
        return nil
    }
    static func decimal(_ value: String) -> Decimal? {
        guard value.range(of: "^[+-]?[0-9]+([.][0-9]+)?$", options: .regularExpression) != nil else { return nil }
        return Decimal(string: value, locale: Locale(identifier: "en_US_POSIX"))
    }
    private static func isoDate(_ value: String) -> Date? {
        let formatter = DateFormatter(); formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(secondsFromGMT: 0); formatter.dateFormat = "yyyy-MM-dd"; formatter.isLenient = false
        guard let date = formatter.date(from: value), formatter.string(from: date) == value else { return nil }
        return date
    }
}
