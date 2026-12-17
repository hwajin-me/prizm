import Foundation

/// One password to check, tied to the item it came from. Lives only for the duration of a
/// breach check; it is never stored, published to the UI or logged.
nonisolated struct BreachCandidate: Sendable {
    let itemID: String
    let password: String
}

/// Progress of a running check, counted in lookups (one per distinct hash prefix), so it says
/// nothing about individual passwords.
nonisolated struct BreachCheckProgress: Equatable, Sendable {
    let completed: Int
    let total: Int
}

/// The outcome holds item IDs only.
nonisolated struct BreachCheckResult: Equatable, Sendable {
    /// Items whose password appears in at least one known breach.
    let breachedItemIDs: Set<String>
    /// Distinct passwords that were looked up.
    let checkedPasswordCount: Int
}

nonisolated enum BreachCheckError: Error, Equatable, LocalizedError {
    /// No connection, or the service could not be reached.
    case offline
    /// The service kept answering "too many requests" after the allowed retries.
    case rateLimited
    /// A server error or an unexpected HTTP status.
    case serviceUnavailable
    /// The response could not be read as a range list.
    case invalidResponse

    var errorDescription: String? {
        switch self {
        case .offline: "Can’t reach the breach service. Check your internet connection and try again."
        case .rateLimited: "The breach service is busy. Wait a minute and try again."
        case .serviceUnavailable: "The breach service isn’t available right now. Try again later."
        case .invalidResponse: "The breach service sent a response VaultPass couldn’t read."
        }
    }
}

/// Looks up passwords in the Have I Been Pwned "Pwned Passwords" corpus using its k-anonymity
/// range API: only the first five hex characters of each password's SHA-1 hash leave the
/// device; matching happens locally against the returned suffixes.
///
/// Callers start it only after an explicit user action. Implementations must deduplicate
/// passwords, bound concurrency, stop promptly on task cancellation and never log passwords,
/// hashes, prefixes, item names or per-item results.
nonisolated protocol CheckBreachedPasswordsUseCase: Sendable {
    func execute(
        _ candidates: [BreachCandidate],
        progress: @escaping @Sendable (BreachCheckProgress) -> Void
    ) async throws -> BreachCheckResult
}
