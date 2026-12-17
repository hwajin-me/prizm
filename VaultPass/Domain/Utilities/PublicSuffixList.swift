import Foundation

/// The Public Suffix List (https://publicsuffix.org, MPL 2.0; bundled as
/// `public_suffix_list.dat` with its licence header). Finds the registrable ("base") domain
/// of a host, the unit Bitwarden's default "Base domain" URI match compares.
///
/// - Security goal: a login saved for `shop.example.co.kr` must never be offered on
///   `other.co.kr`, and one saved for `alice.github.io` never on `bob.github.io`. Both the
///   ICANN and the private sections are applied, because private entries such as `github.io`
///   mark where independent owners begin.
/// - Fails closed: when the list cannot be read, every host is its own base domain, so
///   matching falls back to the exact host (the behaviour before this list existed).
/// - Rules follow the publicsuffix.org algorithm: exception rules (`!`) win, then the longest
///   of the exact and wildcard (`*.`) rules, then the implicit `*` rule.
/// - Hosts and rules are compared in Unicode form: `xn--` labels are decoded with Punycode
///   (RFC 3492) so either spelling of an internationalized domain matches.
/// - The list is parsed once, lazily, behind a lock; call `prewarm()` early to keep the
///   parse off the main actor. Rules are kept as three string sets (about 10,000 entries).
nonisolated final class PublicSuffixList: @unchecked Sendable {

    typealias Loader = @Sendable () throws -> String

    private struct Rules {
        var exact: Set<String> = []
        /// `*.ck` is stored as `ck`.
        var wildcard: Set<String> = []
        /// `!www.ck` is stored as `www.ck`.
        var exception: Set<String> = []
    }

    private let loader: Loader
    private let lock = NSLock()
    private var loaded = false
    private var rules: Rules?

    init(loader: @escaping Loader) { self.loader = loader }

    /// The list bundled with the running app or extension.
    static let shared = PublicSuffixList(loader: {
        guard let url = Bundle.main.url(forResource: "public_suffix_list", withExtension: "dat") else {
            throw CocoaError(.fileNoSuchFile)
        }
        return try String(contentsOf: url, encoding: .utf8)
    })

    /// Parses the list on a background task, so the first match on the main actor is cheap.
    func prewarm() {
        Task.detached(priority: .utility) { [self] in _ = self.currentRules() }
    }

    /// True once the list was read successfully.
    var isAvailable: Bool { currentRules() != nil }

    /// The registrable domain of `host` ("example.co.kr" for "a.b.example.co.kr"), in
    /// canonical form (lower-case Unicode). Nil for IP addresses, single labels, public
    /// suffixes themselves, and every host when the list is unavailable.
    func registrableDomain(for host: String) -> String? {
        guard let labels = Self.labels(of: host), labels.count >= 2, let rules = currentRules() else { return nil }
        let suffixCount = Self.suffixLabelCount(labels, rules: rules)
        guard labels.count > suffixCount else { return nil }
        return labels.suffix(suffixCount + 1).joined(separator: ".")
    }

    /// The public suffix of `host` ("co.kr"), or nil under the same conditions as above.
    func publicSuffix(for host: String) -> String? {
        guard let labels = Self.labels(of: host), labels.count >= 2, let rules = currentRules() else { return nil }
        return labels.suffix(Self.suffixLabelCount(labels, rules: rules)).joined(separator: ".")
    }

    /// Lower-case Unicode form of a host: trailing dot removed, `xn--` labels decoded.
    /// Returns nil for an empty host.
    static func canonicalHost(_ host: String) -> String? {
        labels(ofCanonical: host)?.joined(separator: ".")
    }

    /// True for IPv4 and IPv6 literals, which have no base domain.
    static func isIPAddress(_ host: String) -> Bool {
        if host.contains(":") { return true }
        let parts = host.split(separator: ".", omittingEmptySubsequences: false)
        return parts.count == 4 && parts.allSatisfy { part in
            !part.isEmpty && part.count <= 3 && part.allSatisfy(\.isASCII) && part.allSatisfy(\.isNumber)
                && (Int(part) ?? 256) <= 255
        }
    }

    // MARK: - Private

    private func currentRules() -> Rules? {
        lock.lock()
        defer { lock.unlock() }
        if !loaded {
            loaded = true
            if let text = try? loader() { rules = Self.parse(text) }
        }
        return rules
    }

    private static func parse(_ text: String) -> Rules? {
        var rules = Rules()
        text.enumerateLines { line, _ in
            // Each rule is the first whitespace-separated token of a line; comments start with //.
            guard let token = line.split(whereSeparator: { $0 == " " || $0 == "\t" }).first,
                  !token.hasPrefix("//") else { return }
            var rule = String(token)
            if rule.hasPrefix("!") {
                rule.removeFirst()
                if let canonical = canonicalHost(rule) { rules.exception.insert(canonical) }
            } else if rule.hasPrefix("*.") {
                rule.removeFirst(2)
                if let canonical = canonicalHost(rule) { rules.wildcard.insert(canonical) }
            } else if let canonical = canonicalHost(rule) {
                rules.exact.insert(canonical)
            }
        }
        return rules.exact.isEmpty ? nil : rules
    }

    /// Number of trailing labels forming the public suffix (at least 1: the implicit `*` rule).
    private static func suffixLabelCount(_ labels: [String], rules: Rules) -> Int {
        for start in labels.indices {
            let candidate = labels[start...].joined(separator: ".")
            if rules.exception.contains(candidate) { return labels.count - start - 1 }
            if rules.exact.contains(candidate) { return labels.count - start }
            if start + 1 < labels.count, rules.wildcard.contains(labels[(start + 1)...].joined(separator: ".")) {
                return labels.count - start
            }
        }
        return 1
    }

    private static func labels(of host: String) -> [String]? {
        guard let labels = labels(ofCanonical: host), !isIPAddress(labels.joined(separator: ".")) else { return nil }
        return labels
    }

    private static func labels(ofCanonical host: String) -> [String]? {
        var value = host.trimmingCharacters(in: .whitespaces).lowercased()
        if value.hasPrefix("["), value.hasSuffix("]") { value = String(value.dropFirst().dropLast()) }
        while value.hasSuffix(".") { value.removeLast() }
        guard !value.isEmpty else { return nil }
        if value.contains(":") { return [value] }  // IPv6 literal
        let labels = value.split(separator: ".", omittingEmptySubsequences: false).map { label -> String in
            guard label.hasPrefix("xn--"), let decoded = Punycode.decode(String(label.dropFirst(4))) else { return String(label) }
            return decoded.lowercased()
        }
        guard !labels.contains(where: \.isEmpty) else { return nil }
        return labels
    }
}

/// RFC 3492 Punycode decoding, used only to compare internationalized host names.
nonisolated enum Punycode {
    private static let base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700, initialBias = 72, initialN = 128

    static func decode(_ input: String) -> String? {
        let scalars = Array(input.unicodeScalars)
        var output: [UnicodeScalar] = []
        var basicEnd = 0
        if let delimiter = scalars.lastIndex(of: "-") {
            for scalar in scalars[..<delimiter] {
                guard scalar.isASCII else { return nil }
                output.append(scalar)
            }
            basicEnd = delimiter + 1
        }
        var n = initialN, i = 0, bias = initialBias
        var index = basicEnd
        while index < scalars.count {
            let oldI = i
            var w = 1
            var k = base
            while true {
                guard index < scalars.count, let digit = digitValue(scalars[index]) else { return nil }
                index += 1
                let (product, overflow1) = digit.multipliedReportingOverflow(by: w)
                let (sum, overflow2) = i.addingReportingOverflow(product)
                guard !overflow1, !overflow2 else { return nil }
                i = sum
                let t = k <= bias ? tMin : (k >= bias + tMax ? tMax : k - bias)
                if digit < t { break }
                let (next, overflow3) = w.multipliedReportingOverflow(by: base - t)
                guard !overflow3 else { return nil }
                w = next
                k += base
            }
            let count = output.count + 1
            bias = adapt(delta: i - oldI, count: count, first: oldI == 0)
            n += i / count
            i %= count
            guard let scalar = UnicodeScalar(n) else { return nil }
            output.insert(scalar, at: i)
            i += 1
        }
        var result = ""
        result.unicodeScalars.append(contentsOf: output)
        return result
    }

    private static func digitValue(_ scalar: UnicodeScalar) -> Int? {
        switch scalar.value {
        case 48...57: Int(scalar.value) - 22      // 0-9 → 26-35
        case 65...90: Int(scalar.value) - 65      // A-Z → 0-25
        case 97...122: Int(scalar.value) - 97     // a-z → 0-25
        default: nil
        }
    }

    private static func adapt(delta: Int, count: Int, first: Bool) -> Int {
        var delta = first ? delta / damp : delta / 2
        delta += delta / count
        var k = 0
        while delta > ((base - tMin) * tMax) / 2 {
            delta /= base - tMin
            k += base
        }
        return k + (base - tMin + 1) * delta / (delta + skew)
    }
}
