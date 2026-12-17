import Foundation

// The two URI match rules that need more than the saved address: equivalent domains (for
// "Base domain") and regular expressions. Shared by the app (Safari, Quick Access, the
// vault), the AutoFill extension and the Safari extension, so all three agree.

/// Groups of domains that name one site, as Bitwarden's "equivalent domains": the server's
/// global groups the user left on plus the user's own groups (`/api/sync` `domains`).
///
/// - Security goal: a login saved for `apple.com` may be offered on `icloud.com` when the
///   user's account says the two are one site, and never otherwise. The groups are not
///   encrypted, so a dishonest server could add `evil.example` to a group; that is why an
///   equivalent-domain match is ranked as a sibling (`LoginURIMatch.Closeness.sibling`): it is
///   listed with the saved host shown, but never chosen or filled without the user picking it.
///   This is a deliberate deviation from Bitwarden, which fills such matches like same-site ones.
/// - Bounded: at most `maxGroups` groups of `maxDomainsPerGroup` domains are kept, so a broken
///   response cannot make every lookup expensive.
nonisolated struct EquivalentDomains: Sendable, Equatable {
    static let maxGroups = 1_000
    static let maxDomainsPerGroup = 200
    /// RFC 1035 §2.3.4: a full domain name is at most 253 characters in text form.
    static let maxDomainLength = 253

    static let none = EquivalentDomains(groups: [])

    /// Canonical (lower-case Unicode, `PublicSuffixList.canonicalHost`) domains, sorted, two
    /// or more per group.
    let groups: [[String]]
    /// Changes whenever the groups do; caches keyed by vault state include it.
    let fingerprint: Int
    private let membership: [String: [Int]]

    init(groups raw: [[String]]) {
        var groups: [[String]] = []
        var membership: [String: [Int]] = [:]
        for group in raw.prefix(Self.maxGroups) {
            var seen: Set<String> = []
            var domains: [String] = []
            for value in group.prefix(Self.maxDomainsPerGroup) {
                guard let domain = Self.canonical(value), seen.insert(domain).inserted else { continue }
                domains.append(domain)
            }
            // A group of one domain says nothing.
            guard domains.count > 1 else { continue }
            domains.sort()
            for domain in domains { membership[domain, default: []].append(groups.count) }
            groups.append(domains)
        }
        var hasher = Hasher()
        hasher.combine(groups)
        self.groups = groups
        self.membership = membership
        self.fingerprint = groups.isEmpty ? 0 : hasher.finalize()
    }

    var isEmpty: Bool { groups.isEmpty }

    /// Every domain sharing a group with `domain`, without `domain` itself.
    func equivalents(of domain: String) -> Set<String> {
        guard let key = Self.canonical(domain), let indexes = membership[key] else { return [] }
        var result: Set<String> = []
        for index in indexes { result.formUnion(groups[index]) }
        result.remove(key)
        return result
    }

    /// True when the two domains are different and share a group.
    func areEquivalent(_ lhs: String, _ rhs: String) -> Bool {
        guard let left = Self.canonical(lhs), let right = Self.canonical(rhs), left != right,
              let groupsOfLeft = membership[left], let groupsOfRight = membership[right] else { return false }
        return !Set(groupsOfLeft).isDisjoint(with: groupsOfRight)
    }

    /// A bare domain name, or nil: anything with a scheme, path, port or user info is not one.
    private static func canonical(_ value: String) -> String? {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.count <= maxDomainLength,
              !trimmed.contains(where: { "/:@?#[]\\ ".contains($0) }),
              let host = PublicSuffixList.canonicalHost(trimmed), host.contains(".") else { return nil }
        return host
    }
}

/// The matching state of this process that does not live in a vault item: the signed-in
/// account's equivalent domains. Set from the decrypted vault's sync data (the app's vault
/// repository, the AutoFill extension's offline vault) and cleared with it on lock or sign-out.
nonisolated final class URIMatchEnvironment: @unchecked Sendable {
    static let shared = URIMatchEnvironment()

    private let lock = NSLock()
    private var domains = EquivalentDomains.none

    var equivalentDomains: EquivalentDomains { lock.withLock { domains } }

    func replaceEquivalentDomains(_ value: EquivalentDomains) {
        lock.withLock { domains = value }
    }
}

/// Bitwarden's "Regular expression" URI rule: the saved value is a pattern searched,
/// case-insensitively and unanchored, in the requested address
/// (`new RegExp(uri, "i").test(url)` in the Bitwarden clients).
///
/// - Security goal: a saved pattern must not let a page stall AutoFill or Safari (ReDoS).
///   Patterns over `maxPatternLength` characters are refused before compiling; the address
///   searched is capped at `maxInputLength`; each search stops after `evaluationBudget`
///   (`NSRegularExpression.MatchingOptions.reportProgress` calls back during long matches),
///   and a pattern that ran out of time is never run again in this process. Only the one
///   address string is searched, never page content.
/// - A refused, invalid or timed-out pattern matches nothing. The reason (never the pattern or
///   the address, which can name a site) goes to `reporter`, which the Data layer points at
///   `os.Logger`. Each pattern is reported once (it is cached as refused), and an address too
///   long to search once per process, so a busy page cannot flood the log.
/// - A pattern can match any site, so a match is ranked as a sibling: listed, but never
///   chosen or filled without the user picking it (see `EquivalentDomains` for the same rule).
nonisolated final class URIPatternMatcher: @unchecked Sendable {
    nonisolated enum Rejection: String, Sendable {
        case tooLong = "pattern too long"
        case invalid = "pattern does not compile"
        case inputTooLong = "address too long"
        case timedOut = "search ran out of time"
    }

    static let maxPatternLength = 500
    static let maxInputLength = 4_096
    static let evaluationBudget: Duration = .milliseconds(50)
    /// Compiled patterns kept at most; the cache starts over when it is full.
    static let maxCachedPatterns = 256

    static let shared = URIPatternMatcher()

    private enum Compiled {
        case ready(NSRegularExpression)
        case refused
    }

    private let lock = NSLock()
    private var cache: [String: Compiled] = [:]
    private var reporter: (@Sendable (Rejection) -> Void)?
    private var compiles = 0
    private var reportedLongAddress = false

    /// Patterns compiled so far; tests check that the cache is used.
    var compileCount: Int { lock.withLock { compiles } }

    init(reporter: (@Sendable (Rejection) -> Void)? = nil) {
        self.reporter = reporter
    }

    /// Replaces where rejections are reported (the Data layer's logger).
    func setReporter(_ reporter: (@Sendable (Rejection) -> Void)?) {
        lock.withLock { self.reporter = reporter }
    }

    /// Whether `pattern` occurs in `address`. False for every refused pattern.
    func matches(pattern: String, in address: String) -> Bool {
        guard let regex = compiled(pattern) else { return false }
        guard address.utf16.count <= Self.maxInputLength else {
            let first = lock.withLock { () -> Bool in
                defer { reportedLongAddress = true }
                return !reportedLongAddress
            }
            if first { report(.inputTooLong) }
            return false
        }
        let clock = ContinuousClock()
        let deadline = clock.now.advanced(by: Self.evaluationBudget)
        var found = false
        var timedOut = false
        regex.enumerateMatches(in: address, options: [.reportProgress],
                               range: NSRange(address.startIndex..., in: address)) { result, _, stop in
            if result != nil {
                found = true
                stop.pointee = true
            } else if clock.now > deadline {
                timedOut = true
                stop.pointee = true
            }
        }
        if timedOut && !found {
            // Never again: a pattern that backtracks this badly would stall every request.
            lock.withLock { cache[pattern] = .refused }
            report(.timedOut)
            return false
        }
        return found
    }

    private func compiled(_ pattern: String) -> NSRegularExpression? {
        if let known = lock.withLock({ cache[pattern] }) {
            if case .ready(let regex) = known { return regex }
            return nil
        }
        let entry: Compiled
        var rejection: Rejection?
        if pattern.isEmpty {
            entry = .refused
            rejection = .invalid
        } else if pattern.count > Self.maxPatternLength {
            entry = .refused
            rejection = .tooLong
        } else {
            do {
                entry = .ready(try NSRegularExpression(pattern: pattern, options: [.caseInsensitive]))
            } catch {
                // The error text quotes the pattern, so only the kind is reported.
                entry = .refused
                rejection = .invalid
            }
        }
        lock.withLock {
            if cache.count >= Self.maxCachedPatterns { cache.removeAll(keepingCapacity: true) }
            cache[pattern] = entry
            compiles += 1
        }
        if let rejection { report(rejection) }
        if case .ready(let regex) = entry { return regex }
        return nil
    }

    private func report(_ rejection: Rejection) {
        let sink = lock.withLock { reporter }
        sink?(rejection)
    }
}

nonisolated extension LoginURIMatch {
    /// Distances that place rule matches after every same-site match of equal closeness.
    static let equivalentDomainDistance = 1_000
    static let patternDistance = 2_000
}
