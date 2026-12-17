import Foundation
@testable import VaultPass

/// Test double for `SyncRepository` — used by `LoginUseCaseTests`.
actor MockSyncRepository: SyncRepository {

    // MARK: - State observations
    // Observations are synchronized across actor and test executors.

    private nonisolated let locked_syncCalled = MockLockedValue<Bool>(false)
    nonisolated var syncCalled: Bool {
        get { locked_syncCalled.value }
        set { locked_syncCalled.value = newValue }
        _modify { yield &locked_syncCalled.value }
    }
    private nonisolated let locked_progressMessages = MockLockedValue<[String]>([])
    nonisolated var progressMessages: [String] {
        get { locked_progressMessages.value }
        set { locked_progressMessages.value = newValue }
        _modify { yield &locked_progressMessages.value }
    }

    // MARK: - Stubs

    private nonisolated let locked_stubbedSyncResult = MockLockedValue<SyncResult>(SyncResult(
        syncedAt:              Date(),
        totalCiphers:          0,
        failedDecryptionCount: 0
    ))
    nonisolated var stubbedSyncResult: SyncResult {
        get { locked_stubbedSyncResult.value }
        set { locked_stubbedSyncResult.value = newValue }
        _modify { yield &locked_stubbedSyncResult.value }
    }
    private nonisolated let locked_syncShouldThrow = MockLockedValue<Error?>(nil)
    nonisolated var syncShouldThrow: Error? {
        get { locked_syncShouldThrow.value }
        set { locked_syncShouldThrow.value = newValue }
        _modify { yield &locked_syncShouldThrow.value }
    }

    // MARK: - SyncRepository

    func sync(progress: @Sendable @escaping (String) -> Void) async throws -> SyncResult {
        syncCalled = true
        if let err = syncShouldThrow { throw err }
        progress("Syncing vault…")
        progress("Decrypting…")
        progressMessages = ["Syncing vault…", "Decrypting…"]
        return stubbedSyncResult
    }
}
