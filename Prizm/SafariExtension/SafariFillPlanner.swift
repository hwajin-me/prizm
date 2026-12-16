import Foundation

/// Turns the values Prizm released for one item into assignments for one snapshot.
nonisolated extension SafariPageAnalysis {

    enum FillPlan: Equatable, Sendable {
        case fill([SafariFillCommand.Assignment])
        /// Nothing on this page takes these values.
        case nothing
        /// The only box for the requested national number could mean another one: nothing is
        /// filled and the popover says why.
        case ambiguous
    }

    /// One form only: the visible form with the most fields that have a value. Ambiguous
    /// national-number boxes count, so their form is refused rather than another one chosen.
    static func plan(values: [String: String], snapshot: SafariPageSnapshot, preferredLanguages: [String] = Locale.preferredLanguages) -> FillPlan {
        let national = nationalKeys.first { values[$0] != nil }
        let all = entries(snapshot, values: values)
        var order: [Int?] = []
        var stats: [Int?: (count: Int, visible: Bool)] = [:]
        for (field, key) in all {
            guard let key, values[key] != nil || (national != nil && key == "national-ambiguous") else { continue }
            if stats[field.form] == nil { order.append(field.form) }
            let current = stats[field.form] ?? (0, false)
            stats[field.form] = (current.count + 1, current.visible || inView(field.rect, viewport: snapshot.viewport))
        }
        var chosen: Int?? = nil
        var best = 0
        for form in order { if let s = stats[form], s.visible, s.count > best { chosen = .some(form); best = s.count } }
        guard best > 0, let form = chosen else { return .nothing }
        let scoped = all.filter { $0.field.form == form }
        if let national, !scoped.contains(where: { $0.key == national }) {
            return scoped.contains(where: { $0.key == "national-ambiguous" }) ? .ambiguous : .nothing
        }
        var context = Context(languages: [snapshot.language] + preferredLanguages + ["en"])
        var out: [SafariFillCommand.Assignment] = []
        func set(_ field: SafariFieldSnapshot, _ value: String) { out.append(.init(element: field.element, value: value)) }

        // The calling code goes first: how the phone box is filled depends on whether it was set.
        for (field, key) in scoped where key == "tel-country-code" && values["tel-country-code"] != nil {
            if let value = value(for: "tel-country-code", field: field, values: values, context: context) {
                set(field, value); context.separateCode = true
            }
        }
        var i = 0
        while i < scoped.count {
            defer { i += 1 }
            let (field, key) = scoped[i]
            guard let key, let raw = values[key], key != "tel-country-code" else { continue }
            if key == "tel" {
                var group = [field]
                var j = i + 1
                while j < scoped.count && group.count < 3 {
                    let next = scoped[j]
                    if next.key == "tel" || (next.key == nil && (next.field.maxLength ?? 0) > 0 && (next.field.maxLength ?? 0) <= 4) { group.append(next.field) } else { break }
                    j += 1
                }
                let digits = (context.separateCode ? values["tel-subscriber"] : nil) ?? values["tel-national"]
                if group.count > 1, let digits, let parts = phoneParts(group, digits: digits, values: values) {
                    zip(group, parts).forEach { set($0, $1) }
                    i += group.count - 1
                    continue
                }
            }
            if key == "license-number", let license = KRLicense(raw) {
                let used = planKRLicense(scoped, at: i, license: license, set: set)
                if used > 0 { i += used - 1 }
                continue
            }
            if nationalKeys.contains(key), field.maxLength == nil, i + 1 < scoped.count, scoped[i + 1].key == key {
                // Several boxes for one number with no stated sizes: split only by the number's
                // known layout (주민등록번호 6/7, マイナンバー 4/4/4); otherwise fill none of them.
                var group = [field]
                var j = i + 1
                while j < scoped.count && scoped[j].key == key { group.append(scoped[j].field); j += 1 }
                if let parts = nationalParts(key, raw, count: group.count) { zip(group, parts).forEach { set($0, $1) } }
                i += group.count - 1
                continue
            }
            guard let value = value(for: key, field: field, values: values, context: context), !value.isEmpty else { continue }
            let splittable = key == "one-time-code" || key == "cc-number" || nationalKeys.contains(key) || key == "kr-license-serial"
                || (key == "postal-code" && value.replacingOccurrences(of: #"[\s-]"#, with: "", options: .regularExpression).allSatisfy(\.isASCIIDigit))
            if splittable, let max = field.maxLength, max < value.count {
                // A code, card number or postal code split over boxes (one digit each, groups of
                // four, 〒123-4567). Continue into following unlabeled boxes; all or nothing.
                let whole = key == "one-time-code" || key == "cc-number" ? value : value.replacingOccurrences(of: #"[\s-]"#, with: "", options: .regularExpression)
                var group = [field]
                var capacity = max
                var j = i + 1
                while j < scoped.count && capacity < whole.count {
                    let next = scoped[j]
                    // 주민등록번호 뒷자리 is often a masked box with no label of its own.
                    let back = key == "kr-rrn" && next.key == "current-password" && next.field.maxLength == 7
                    guard next.key == key || next.key == nil || back, let size = next.field.maxLength, next.field.tag != "select" else { break }
                    group.append(next.field); capacity += size; j += 1
                }
                guard capacity >= whole.count else { continue }
                var rest = Substring(whole)
                for box in group {
                    let size = box.maxLength ?? 0
                    set(box, String(rest.prefix(size))); rest = rest.dropFirst(size)
                }
                i += group.count - 1
                continue
            }
            if let max = field.maxLength, field.tag != "select", value.count > max { continue }
            set(field, value)
        }
        return out.isEmpty ? .nothing : .fill(out)
    }

    struct Context {
        var languages: [String]
        var separateCode = false
    }

    // MARK: - Values

    static func value(for key: String, field: SafariFieldSnapshot, values: [String: String], context: Context) -> String? {
        let text = field.tag != "select"
        if key == "tel" { return text ? phone(field, values: values, separateCode: context.separateCode) : nil }
        if key == "tel-national" {
            let value = context.separateCode ? (values["tel-subscriber"] ?? values["tel-national"]) : values["tel-national"]
            return value.flatMap { fits(field, $0) ? $0 : nil }
        }
        if key == "tel-country-code" {
            guard let value = values["tel-country-code"] else { return nil }
            if text { return fits(field, value) ? value : fits(field, String(value.dropFirst())) ? String(value.dropFirst()) : nil }
            return callingCodeOption(field.options, values: values)?.value
        }
        var candidate = values[key]
        if key == "cc-exp", let monthValue = values["cc-exp-month"], let year = values["cc-exp-year"] {
            let month = monthValue.count < 2 ? "0" + monthValue : monthValue
            let fullYear = year.count == 2 ? "20" + year : year
            let hint = field.placeholder + " " + field.ariaLabel
            candidate = field.type == "month" ? fullYear + "-" + month
                : hint.range(of: "yyyy", options: .caseInsensitive) != nil || field.maxLength == 7 ? month + "/" + fullYear
                : month + "/" + String(fullYear.suffix(2))
        }
        guard var value = candidate, !value.isEmpty else { return nil }
        // Prefer digits: grouping can exceed the site's maximum length.
        if key == "cc-number" { value = value.filter(\.isASCIIDigit) }
        if key == "cc-exp-month" && text && field.maxLength == 2 && value.count < 2 { value = "0" + value }
        if key == "cc-exp-year" && text && field.maxLength == 2 { value = String(value.suffix(2)) }
        if key == "cc-exp-year" && text && field.maxLength == 4 && value.count == 2 { value = "20" + value }
        if key == "street-address" && field.tag != "textarea" { value = value.replacingOccurrences(of: "\n", with: ", ") }
        // ZIP+4 into a five-character ZIP box.
        if key == "postal-code" && text && field.maxLength == 5,
           value.range(of: #"^\d{5}-\d{4}$"#, options: .regularExpression) != nil { value = String(value.prefix(5)) }
        if (key == "document-expiry" || key == "document-issued") && text { value = date(field, value) }
        if !text { return option(field, key: key, value: value, values: values, languages: context.languages)?.value }
        return value
    }

    /// maxlength, numeric-only inputs and the page's own pattern decide which phone form fits.
    static func fits(_ field: SafariFieldSnapshot, _ value: String) -> Bool {
        guard !value.isEmpty else { return false }
        if let max = field.maxLength, value.count > max { return false }
        if (field.type == "number" || field.inputMode == "numeric") && !value.allSatisfy(\.isASCIIDigit) { return false }
        // An invalid pattern is ignored by browsers too.
        if !field.pattern.isEmpty, let regex = try? NSRegularExpression(pattern: "^(?:" + field.pattern + ")$"),
           regex.firstMatch(in: value, range: NSRange(value.startIndex..., in: value)) == nil { return false }
        return true
    }

    static func phone(_ field: SafariFieldSnapshot, values: [String: String], separateCode: Bool) -> String? {
        // With the country chosen in its own control, the box takes the national part only.
        let order = separateCode ? ["tel-subscriber", "tel-national"] : ["tel", "tel-e164", "tel-national", "tel-subscriber"]
        return order.lazy.compactMap { values[$0] }.first { fits(field, $0) }
    }

    /// One number over two or three boxes: 010 / 1234 / 5678, 415 / 555 / 2671, a prefix
    /// dropdown plus boxes. nil when the boxes look like separate phone fields.
    static func phoneParts(_ boxes: [SafariFieldSnapshot], digits: String, values: [String: String]) -> [String]? {
        guard (2...3).contains(boxes.count) else { return nil }
        let first = boxes[0], rest = Array(boxes.dropFirst())
        let select = first.tag == "select"
        let named = boxes.count == 3 && boxes.enumerated().allSatisfy { n, b in (b.name.isEmpty ? b.idAttribute : b.name).hasSuffix(String(n + 1)) }
        let short = boxes.allSatisfy { $0.tag == "select" || (($0.maxLength ?? 0) > 0 && ($0.maxLength ?? 0) <= 5) }
        guard select || short || named, !rest.contains(where: { $0.tag == "select" }) else { return nil }
        let code = values["tel-country-code"]
        let head: String
        if select {
            guard let found = first.options.map({ $0.value.trimmingCharacters(in: .whitespaces) })
                .filter({ (1...4).contains($0.count) && $0.allSatisfy(\.isASCIIDigit) && digits.hasPrefix($0) })
                .max(by: { $0.count < $1.count }) else { return nil }
            head = found
        } else {
            var size = code == "+1" ? 3 : code == "+82" ? (digits.hasPrefix("02") ? 2 : 3)
                : digits.count - rest.reduce(0) { $0 + ($1.maxLength ?? 4) }
            if let max = first.maxLength { size = min(size, max) }
            guard size >= 1 else { return nil }
            head = String(digits.prefix(size))
        }
        let remaining = String(digits.dropFirst(head.count))
        var parts = [remaining]
        if rest.count == 2 {
            let last = min(rest[1].maxLength ?? 4, 4, remaining.count - 1)
            guard last >= 0 else { return nil }
            parts = [String(remaining.prefix(remaining.count - last)), String(remaining.suffix(last))]
        }
        for (n, part) in parts.enumerated() {
            if part.isEmpty { return nil }
            if let max = rest[n].maxLength, part.count > max { return nil }
        }
        return [head] + parts
    }

    /// Template dates are stored yyyy-mm-dd; match the box's own format where it says one.
    static func date(_ field: SafariFieldSnapshot, _ value: String) -> String {
        guard value.range(of: #"^\d{4}-\d{2}-\d{2}$"#, options: .regularExpression) != nil else { return value }
        if field.type == "date" { return value }
        if field.type == "month" { return String(value.prefix(7)) }
        let hint = (field.placeholder + " " + field.ariaLabel).lowercased()
        if field.maxLength == 8 || hint.contains("yyyymmdd") { return value.replacingOccurrences(of: "-", with: "") }
        if hint.range(of: #"yyyy\s*/\s*mm"#, options: .regularExpression) != nil { return value.replacingOccurrences(of: "-", with: "/") }
        if hint.range(of: #"yyyy\s*\.\s*mm"#, options: .regularExpression) != nil { return value.replacingOccurrences(of: "-", with: ".") }
        return value
    }

    // MARK: - Dropdowns

    static let usStates: [String: String] = ["AL": "Alabama", "AK": "Alaska", "AZ": "Arizona", "AR": "Arkansas", "CA": "California",
        "CO": "Colorado", "CT": "Connecticut", "DE": "Delaware", "DC": "District of Columbia", "FL": "Florida", "GA": "Georgia",
        "HI": "Hawaii", "ID": "Idaho", "IL": "Illinois", "IN": "Indiana", "IA": "Iowa", "KS": "Kansas", "KY": "Kentucky",
        "LA": "Louisiana", "ME": "Maine", "MD": "Maryland", "MA": "Massachusetts", "MI": "Michigan", "MN": "Minnesota",
        "MS": "Mississippi", "MO": "Missouri", "MT": "Montana", "NE": "Nebraska", "NV": "Nevada", "NH": "New Hampshire",
        "NJ": "New Jersey", "NM": "New Mexico", "NY": "New York", "NC": "North Carolina", "ND": "North Dakota", "OH": "Ohio",
        "OK": "Oklahoma", "OR": "Oregon", "PA": "Pennsylvania", "RI": "Rhode Island", "SC": "South Carolina", "SD": "South Dakota",
        "TN": "Tennessee", "TX": "Texas", "UT": "Utah", "VT": "Vermont", "VA": "Virginia", "WA": "Washington", "WV": "West Virginia",
        "WI": "Wisconsin", "WY": "Wyoming", "PR": "Puerto Rico", "GU": "Guam", "VI": "U.S. Virgin Islands", "AS": "American Samoa",
        "MP": "Northern Mariana Islands"]

    /// Names a region code goes by: the page's language, the user's languages and English.
    static func countryNames(_ value: String, languages: [String]) -> Set<String> {
        let raw = value.trimmingCharacters(in: .whitespacesAndNewlines)
        var names: Set<String> = [raw.lowercased()]
        guard raw.count == 2, raw.allSatisfy({ $0.isASCII && $0.isLetter }) else { return names }
        for language in languages where !language.isEmpty {
            if let name = Locale(identifier: language).localizedString(forRegionCode: raw.uppercased()) { names.insert(name.lowercased()) }
        }
        return names
    }

    private static let plusCode = Pattern(#"\+\s?(\d{1,3})\b"#)
    private static let regionToken = Pattern(#"(?:^|[^A-Z])([A-Z]{2})(?:[^A-Z]|$)"#)

    /// Calling-code dropdowns: "+82", "82", "KR", "South Korea (+82)". Shared codes (+1, +7,
    /// +44) are matched to a region only when Prizm knows it; otherwise nothing is chosen.
    static func callingCodeOption(_ all: [SafariSelectOption], values: [String: String]) -> SafariSelectOption? {
        let options = all.filter { !$0.value.trimmingCharacters(in: .whitespaces).isEmpty }
        let code = (values["tel-country-code"] ?? "").filter(\.isASCIIDigit)
        guard !code.isEmpty else { return nil }
        func capture(_ pattern: Pattern, _ text: String) -> String? {
            guard let match = pattern.regex.firstMatch(in: text, range: NSRange(text.startIndex..., in: text)),
                  let range = Range(match.range(at: 1), in: text) else { return nil }
            return String(text[range])
        }
        func codeOf(_ o: SafariSelectOption) -> String? {
            if let found = capture(plusCode, o.value + " " + o.text) { return found }
            let value = o.value.trimmingCharacters(in: .whitespaces)
            return (1...3).contains(value.count) && value.allSatisfy(\.isASCIIDigit) ? value : nil
        }
        func regionOf(_ o: SafariSelectOption) -> String? { capture(regionToken, o.value.uppercased()) }
        let byCode = options.filter { codeOf($0) == code }
        if let region = values["tel-region"] {
            if let both = byCode.first(where: { regionOf($0) == region }) { return both }
            let regional = options.filter { regionOf($0) == region && (codeOf($0) == nil || codeOf($0) == code) }
            if regional.count == 1 { return regional[0] }
        }
        return !byCode.isEmpty && Set(byCode.map(\.value)).count == 1 ? byCode[0] : nil
    }

    static func option(_ field: SafariFieldSnapshot, key: String, value: String, values: [String: String], languages: [String]) -> SafariSelectOption? {
        let options = field.options.filter { !$0.value.trimmingCharacters(in: .whitespaces).isEmpty }
        if key == "tel-country-code" { return callingCodeOption(options, values: values) }
        func norm(_ v: String) -> String { v.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
        if let exact = options.first(where: { norm($0.value) == norm(value) || norm($0.text) == norm(value) }) { return exact }
        if key == "country" || key == "country-name" {
            let wanted = countryNames(value, languages: languages)
            return options.first { wanted.contains(norm($0.text)) || !countryNames($0.value, languages: languages).isDisjoint(with: wanted) }
        }
        if key == "cc-exp-month" { return options.first { Int($0.value) != nil && Int($0.value) == Int(value) } }
        if key == "cc-exp-year" { return options.first { $0.value.suffix(2) == value.suffix(2) } }
        if key == "address-level1", let alias = usStates.first(where: { norm($0.key) == norm(value) || norm($0.value) == norm(value) }),
           let match = options.first(where: { [norm($0.value), norm($0.text)].contains { $0 == norm(alias.key) || $0 == norm(alias.value) } }) {
            return match
        }
        if key == "address-level1" || key == "address-level2" {
            // "서울" ↔ "서울특별시", "東京" ↔ "東京都": only a single unambiguous prefix match.
            let v = norm(value)
            let prefixed = v.count < 2 ? [] : options.filter { let t = norm($0.text); return t.hasPrefix(v) || (t.count >= 2 && v.hasPrefix(t)) }
            if prefixed.count == 1 { return prefixed[0] }
        }
        return nil
    }

    // MARK: - National numbers

    /// Known box layouts of national numbers, used only when the page states no box sizes.
    static func nationalParts(_ key: String, _ value: String, count: Int) -> [String]? {
        let digits = value.filter { !$0.isWhitespace && $0 != "-" }
        let layouts: [String: [Int: [Int]]] = ["kr-rrn": [2: [6, 7]], "jp-my-number": [3: [4, 4, 4]], "license-number": [4: [2, 2, 6, 2]]]
        guard let sizes = layouts[key]?[count], sizes.reduce(0, +) == digits.count else { return nil }
        var rest = Substring(digits)
        return sizes.map { size in defer { rest = rest.dropFirst(size) }; return String(rest.prefix(size)) }
    }

    /// Korean licence regions: code and name. "11-…" and "서울-…" are the same licence.
    static let krLicenseRegions: [String: String] = ["11": "서울", "12": "부산", "13": "경기", "14": "강원", "15": "충북", "16": "충남",
        "17": "전북", "18": "전남", "19": "경북", "20": "경남", "21": "제주", "22": "대구", "23": "인천", "24": "광주",
        "25": "대전", "26": "울산", "28": "경기북부"]

    struct KRLicense: Equatable {
        let code: String, name: String, rest: String
        /// Only the Korean layouts NN-NN-NNNNNN-NN or "서울-NN-NNNNNN-NN": twelve bare digits may
        /// be a Japanese licence.
        init?(_ value: String) {
            let text = value.trimmingCharacters(in: .whitespacesAndNewlines)
            if let match = text.wholeMatch(of: #/([가-힣]+)[\s-]*(\d{2})[\s-]*(\d{6})[\s-]*(\d{2})/#) {
                let name = String(match.1)
                guard let code = krLicenseRegions.first(where: { $0.value == name })?.key else { return nil }
                self.code = code; self.name = name; rest = String(match.2) + String(match.3) + String(match.4)
                return
            }
            guard text.wholeMatch(of: #/\d{2}-\d{2}-\d{6}-\d{2}/#) != nil else { return nil }
            let digits = text.filter(\.isASCIIDigit)
            guard let name = krLicenseRegions[String(digits.prefix(2))] else { return nil }
            code = String(digits.prefix(2)); self.name = name; rest = String(digits.dropFirst(2))
        }
    }

    /// The option of a licence-region dropdown for this licence, or nil: never a guess.
    static func krRegionOption(_ field: SafariFieldSnapshot, _ license: KRLicense) -> SafariSelectOption? {
        let exact = field.options.filter { option in
            [option.value, option.text].contains { raw in
                let v = raw.trimmingCharacters(in: .whitespacesAndNewlines)
                return v == license.code || v == license.name || v.filter { !$0.isWhitespace } == license.name + "(" + license.code + ")"
            }
        }
        return exact.count == 1 ? exact[0] : nil
    }

    /// An optional region dropdown just before the number boxes, then one box or boxes
    /// 2-2-6-2 (2-6-2 after the dropdown). Returns entries used; 0 when the page does not fit.
    static func planKRLicense(_ scoped: [(field: SafariFieldSnapshot, key: String?)], at i: Int, license: KRLicense,
                              set: (SafariFieldSnapshot, String) -> Void) -> Int {
        let first = scoped[i].field
        if first.tag == "select" {
            // The dropdown itself is labelled as the licence number.
            guard let option = krRegionOption(first, license),
                  let boxes = krLicenseBoxes(scoped, from: i + 1, digits: license.rest, afterRegion: true) else { return 0 }
            set(first, option.value); boxes.forEach { set($0.0, $0.1) }
            return boxes.count + 1
        }
        if i > 0, scoped[i - 1].field.tag == "select", let region = krRegionOption(scoped[i - 1].field, license) {
            guard let boxes = krLicenseBoxes(scoped, from: i, digits: license.rest, afterRegion: false) else { return 0 }
            set(scoped[i - 1].field, region.value); boxes.forEach { set($0.0, $0.1) }
            return boxes.count
        }
        guard let boxes = krLicenseBoxes(scoped, from: i, digits: license.code + license.rest, afterRegion: false) else { return 0 }
        boxes.forEach { set($0.0, $0.1) }
        return boxes.count
    }

    private static func krLicenseBoxes(_ scoped: [(field: SafariFieldSnapshot, key: String?)], from start: Int, digits: String,
                                       afterRegion: Bool) -> [(SafariFieldSnapshot, String)]? {
        var group: [SafariFieldSnapshot] = []
        var j = start
        while j < scoped.count && group.count < 4 {
            let (field, key) = scoped[j]
            // Right after the region dropdown the number boxes are often unlabeled.
            guard field.tag != "select", key == "license-number" || (key == nil && (!group.isEmpty || afterRegion)) else { break }
            // A first box that holds the whole number takes no unlabeled followers.
            if key == nil && !afterRegion && group.count == 1 && !((group[0].maxLength ?? 0) > 0 && (group[0].maxLength ?? 0) < digits.count) { break }
            group.append(field); j += 1
        }
        guard !group.isEmpty else { return nil }
        if group.count == 1 {
            let box = group[0]
            let d = Array(digits)
            let dashed = digits.count == 12 ? [String(d[0..<2]), String(d[2..<4]), String(d[4..<10]), String(d[10...])].joined(separator: "-")
                : digits.count == 10 ? [String(d[0..<2]), String(d[2..<8]), String(d[8...])].joined(separator: "-") : digits
            if box.maxLength == nil || (box.maxLength ?? 0) >= dashed.count { return [(box, dashed)] }
            return (box.maxLength ?? 0) >= digits.count ? [(box, digits)] : nil
        }
        let sizes: [Int]?
        if group.allSatisfy({ $0.maxLength != nil }) { sizes = group.map { $0.maxLength ?? 0 } }
        else if digits.count == 12 && group.count == 4 { sizes = [2, 2, 6, 2] }
        else if digits.count == 10 && group.count == 3 { sizes = [2, 6, 2] }
        else { sizes = nil }
        guard let sizes, sizes.reduce(0, +) == digits.count else { return nil }
        var rest = Substring(digits)
        return zip(group, sizes).map { box, size in defer { rest = rest.dropFirst(size) }; return (box, String(rest.prefix(size))) }
    }
}

nonisolated private extension Character {
    var isASCIIDigit: Bool { isASCII && isNumber }
}
