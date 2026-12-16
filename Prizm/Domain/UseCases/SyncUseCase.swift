import Foundation

/// Fetches the encrypted vault from the server and populates the in-memory store.
/// Called after login and after every relaunch + unlock.
protocol SyncUseCase {
    func discardPendingPasskeyChange(_ id: UUID) async throws
    func restoreSnapshot() async throws -> SyncResult?
    func execute(progress: @Sendable @escaping (String) -> Void) async throws -> SyncResult
}

extension SyncUseCase {
    func restoreSnapshot() async throws -> SyncResult? { nil }
    func discardPendingPasskeyChange(_ id: UUID) async throws { throw CocoaError(.featureUnsupported) }
}
