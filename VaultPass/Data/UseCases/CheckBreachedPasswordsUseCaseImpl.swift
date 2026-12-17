import Foundation
import os.log

/// Checks passwords against Have I Been Pwned with the k-anonymity range API.
///
/// Security goal: find passwords that appear in public breach corpora without disclosing them.
/// Each distinct password is hashed once (`BreachLookupHashing`, SHA-1 as required by the API);
/// only the five-character prefix of each distinct hash is requested, at most once per check;
/// matching against the returned suffixes is done locally.
///
/// - Concurrency is bounded (`maxConcurrentRequests`) to stay polite to a free public service.
/// - Cancellation (lock, sign-out, leaving the screen) stops new requests and cancels in-flight
///   ones; the first error ends the check and cancels the rest.
/// - Intentionally NOT done: no persistence of hashes, prefixes or results, and no logging of
///   counts, prefixes, hashes, passwords or item names.
nonisolated final class CheckBreachedPasswordsUseCaseImpl: CheckBreachedPasswordsUseCase {

    static let defaultMaxConcurrentRequests = 4

    private let hasher: any BreachLookupHashing
    private let client: any PwnedPasswordsRangeFetching
    private let maxConcurrentRequests: Int
    private let logger = Logger(subsystem: "com.vaultpass", category: "BreachCheck")

    init(hasher: any BreachLookupHashing = SHA1BreachLookupHasher(),
         client: any PwnedPasswordsRangeFetching = PwnedPasswordsRangeClient(),
         maxConcurrentRequests: Int = CheckBreachedPasswordsUseCaseImpl.defaultMaxConcurrentRequests) {
        self.hasher = hasher
        self.client = client
        self.maxConcurrentRequests = max(1, maxConcurrentRequests)
    }

    func execute(
        _ candidates: [BreachCandidate],
        progress: @escaping @Sendable (BreachCheckProgress) -> Void
    ) async throws -> BreachCheckResult {
        do {
            return try await run(candidates, progress: progress)
        } catch is CancellationError {
            throw CancellationError()
        } catch let error as BreachCheckError {
            logger.error("Breach check stopped: \(String(describing: error), privacy: .public)")
            throw error
        }
    }

    /// `@concurrent` so hashing and parsing never run on the caller's (main) actor.
    @concurrent private func run(
        _ candidates: [BreachCandidate],
        progress: @escaping @Sendable (BreachCheckProgress) -> Void
    ) async throws -> BreachCheckResult {
        // Full hash -> items that use the password. One hash per distinct password.
        var itemsByHash: [String: [String]] = [:]
        var hashByPassword: [Data: String] = [:]   // bytes, because the service hashes bytes
        for (index, candidate) in candidates.enumerated() {
            if index % 256 == 0 { try Task.checkCancellation() }
            let key: String
            let bytes = Data(candidate.password.utf8)
            if let known = hashByPassword[bytes] {
                key = known
            } else {
                key = hasher.lookupKey(for: candidate.password)
                hashByPassword[bytes] = key
            }
            itemsByHash[key, default: []].append(candidate.itemID)
        }
        hashByPassword.removeAll()

        var wantedByPrefix: [String: Set<String>] = [:]
        for key in itemsByHash.keys where key.count == 40 {
            wantedByPrefix[String(key.prefix(5)), default: []].insert(String(key.dropFirst(5)))
        }
        let prefixes = wantedByPrefix.keys.sorted()
        let total = prefixes.count
        progress(BreachCheckProgress(completed: 0, total: total))

        let client = self.client
        let limit = maxConcurrentRequests
        var breachedHashes = Set<String>()
        try await withThrowingTaskGroup(of: (String, Set<String>).self) { group in
            var next = 0
            var completed = 0
            while next < min(limit, total) {
                let prefix = prefixes[next], wanted = wantedByPrefix[prefix] ?? []
                group.addTask { (prefix, try await Self.lookup(prefix, wanted: wanted, client: client)) }
                next += 1
            }
            while let finished = try await group.next() {
                let (prefix, found) = finished
                for suffix in found { breachedHashes.insert(prefix + suffix) }
                completed += 1
                progress(BreachCheckProgress(completed: completed, total: total))
                if next < total {
                    let prefix = prefixes[next], wanted = wantedByPrefix[prefix] ?? []
                    group.addTask { (prefix, try await Self.lookup(prefix, wanted: wanted, client: client)) }
                    next += 1
                }
            }
        }

        let breachedIDs = Set(breachedHashes.flatMap { itemsByHash[$0] ?? [] })
        return BreachCheckResult(breachedItemIDs: breachedIDs, checkedPasswordCount: itemsByHash.count)
    }

    private static func lookup(_ prefix: String, wanted: Set<String>,
                               client: any PwnedPasswordsRangeFetching) async throws -> Set<String> {
        try Task.checkCancellation()
        let body = try await client.fetchRange(prefix: prefix)
        return try PwnedRangeResponseParser.breachedSuffixes(in: body, among: wanted)
    }
}
