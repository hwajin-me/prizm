import XCTest
@testable import VaultPass

/// Codex P2: earlier versions' `vault.json` files in the app container and in the group folder
/// can belong to different accounts; migration must keep both, keep the newer of duplicates and
/// survive interruption. Temporary directories and an in-memory Keychain only.
final class LegacySnapshotMigrationTests: XCTestCase {
    private var root: URL!
    private var legacy: URL!
    private var groupFolder: URL!
    private var cache: EncryptedVaultCache!
    private var location: AppGroupVaultCacheLocation!
    private var keychain: EphemeralKeychain!

    override func setUpWithError() throws {
        try super.setUpWithError()
        root = FileManager.default.temporaryDirectory.appendingPathComponent("LegacyMigration-" + UUID().uuidString)
        legacy = root.appendingPathComponent("app")
        let group = root.appendingPathComponent("group")
        groupFolder = group.appendingPathComponent("EncryptedVault")
        try FileManager.default.createDirectory(at: legacy, withIntermediateDirectories: true)
        let legacyDirectory: URL = legacy
        location = AppGroupVaultCacheLocation(groupContainer: { group }, legacyDirectory: { legacyDirectory })
        keychain = EphemeralKeychain(defaultServerBinding: true)
        cache = EncryptedVaultCache(location: location, keychain: keychain)
    }

    override func tearDownWithError() throws {
        if let root, FileManager.default.fileExists(atPath: root.path) {
            // A test makes the group folder read-only; restore it so the folder can be removed.
            if FileManager.default.fileExists(atPath: groupFolder.path) {
                try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: groupFolder.path)
            }
            try FileManager.default.removeItem(at: root)
        }
        try super.tearDownWithError()
    }

    private func snapshot(_ account: String, _ marker: String) -> EncryptedVaultSnapshot {
        EncryptedVaultSnapshot(accountID: account, revisionDate: Date(timeIntervalSince1970: 1_000),
                               payload: Data(#"{"profile":{"id":"\#(account)"},"marker":"\#(marker)"}"#.utf8))
    }

    private func perAccountFile(_ account: String) -> URL {
        groupFolder.appendingPathComponent(EncryptedVaultCache.fileName(for: account))
    }

    private var appContainerFile: URL { legacy.appendingPathComponent(EncryptedVaultCache.legacyFileName) }
    private var groupLegacyFile: URL { groupFolder.appendingPathComponent(EncryptedVaultCache.legacyFileName) }

    private func exists(_ url: URL) -> Bool { FileManager.default.fileExists(atPath: url.path) }

    /// The bug: with A in the app container and B in the group `vault.json`, A was deleted.
    func testLegacyFilesOfDifferentAccountsBothSurvive() async throws {
        try await cache.write(snapshot("account-a", "a"))
        try await cache.write(snapshot("account-b", "b"))
        try FileManager.default.moveItem(at: perAccountFile("account-a"), to: appContainerFile)
        try FileManager.default.moveItem(at: perAccountFile("account-b"), to: groupLegacyFile)

        let a = try await cache.read(accountID: "account-a")
        let b = try await cache.read(accountID: "account-b")
        XCTAssertEqual(a?.payload, snapshot("account-a", "a").payload)
        XCTAssertEqual(b?.payload, snapshot("account-b", "b").payload)
        XCTAssertFalse(exists(appContainerFile))
        XCTAssertFalse(exists(groupLegacyFile))
    }

    func testOlderDuplicateDoesNotReplaceTheNewerFile() async throws {
        try await cache.write(snapshot("account-a", "old"))
        let old = try Data(contentsOf: perAccountFile("account-a"))
        try await cache.write(snapshot("account-a", "new"))
        try old.write(to: appContainerFile)

        let read = try await cache.read(accountID: "account-a")
        XCTAssertEqual(read?.payload, snapshot("account-a", "new").payload)
        XCTAssertFalse(exists(appContainerFile), "the superseded copy is removed")
    }

    func testNewerLegacyCopyReplacesAnOlderFile() async throws {
        try await cache.write(snapshot("account-a", "old"))
        let old = try Data(contentsOf: perAccountFile("account-a"))
        try await cache.write(snapshot("account-a", "new"))
        try FileManager.default.moveItem(at: perAccountFile("account-a"), to: appContainerFile)
        try old.write(to: perAccountFile("account-a"))

        let read = try await cache.read(accountID: "account-a")
        XCTAssertEqual(read?.payload, snapshot("account-a", "new").payload)
        XCTAssertFalse(exists(appContainerFile))
    }

    /// A crash after installing but before deleting the source: the retry only deletes.
    func testMigrationInterruptedBeforeDeletingTheSourceCompletesOnRetry() async throws {
        try await cache.write(snapshot("account-a", "a"))
        try FileManager.default.copyItem(at: perAccountFile("account-a"), to: groupLegacyFile)

        XCTAssertEqual(try LegacySnapshotMigration.migrate(source: groupLegacyFile, into: groupFolder), .superseded)
        XCTAssertFalse(exists(groupLegacyFile))
        XCTAssertEqual(try LegacySnapshotMigration.migrate(source: groupLegacyFile, into: groupFolder), .absent)
        let read = try await cache.read(accountID: "account-a")
        XCTAssertEqual(read?.payload, snapshot("account-a", "a").payload)
    }

    /// A failed install keeps the source; the next access migrates it.
    func testFailedMigrationKeepsTheSourceAndIsRetried() async throws {
        try await cache.write(snapshot("account-a", "a"))
        try FileManager.default.moveItem(at: perAccountFile("account-a"), to: appContainerFile)
        try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: groupFolder.path)

        XCTAssertThrowsError(try LegacySnapshotMigration.migrate(source: appContainerFile, into: groupFolder))
        XCTAssertTrue(exists(appContainerFile), "nothing is deleted before its migration succeeded")
        XCTAssertFalse(exists(perAccountFile("account-a")))

        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: groupFolder.path)
        let read = try await cache.read(accountID: "account-a")
        XCTAssertEqual(read?.payload, snapshot("account-a", "a").payload)
        XCTAssertFalse(exists(appContainerFile))
        let leftovers = try FileManager.default.contentsOfDirectory(atPath: groupFolder.path)
            .filter(LegacySnapshotMigration.isTemporaryFile)
        XCTAssertEqual(leftovers, [], "no temp copies of ciphertext remain")
    }

    /// Nothing can tell an unreadable file's account, so it stays (logged) instead of being lost.
    func testUnreadableLegacyFileStaysInPlace() throws {
        try FileManager.default.createDirectory(at: groupFolder, withIntermediateDirectories: true)
        try Data("not a snapshot".utf8).write(to: appContainerFile)
        XCTAssertThrowsError(try LegacySnapshotMigration.migrate(source: appContainerFile, into: groupFolder))
        XCTAssertTrue(exists(appContainerFile))
    }

    // MARK: - Red team P2: migration and writes share one lock

    /// A sync (here a second cache, as the AutoFill extension would be) that starts while a
    /// migration is between staging and installing must wait for it and then win.
    func testWriteDuringMigrationOfAnOlderCopyIsNeverLost() async throws {
        try await assertWriteDuringMigrationSurvives(legacyIsNewer: false)
    }

    func testWriteDuringMigrationOfANewerCopyIsNeverLost() async throws {
        try await assertWriteDuringMigrationSurvives(legacyIsNewer: true)
    }

    private func assertWriteDuringMigrationSurvives(legacyIsNewer: Bool,
                                                    file: StaticString = #filePath, line: UInt = #line) async throws {
        try await cache.write(snapshot("account-a", "n"))
        let older = try Data(contentsOf: perAccountFile("account-a"))
        try await cache.write(snapshot("account-a", "n+1"))
        if legacyIsNewer {
            try FileManager.default.moveItem(at: perAccountFile("account-a"), to: appContainerFile)
            try older.write(to: perAccountFile("account-a"))
        } else {
            try older.write(to: appContainerFile)
        }

        let other = EncryptedVaultCache(location: location, keychain: keychain)
        let probe = MigrationProbe()
        let lockPath = groupFolder.appendingPathComponent("snapshot.lock").path
        let latest = snapshot("account-a", "n+2")
        await cache.setMigrationHookForTesting {
            probe.record(lockHeld: Self.isLockedByAnotherDescriptor(lockPath)) {
                Task { try await other.write(latest) }
            }
            // Give the concurrent write time to reach the lock while migration is mid-flight.
            usleep(100_000)
        }

        _ = try await cache.read(accountID: "account-a")
        try await probe.writer?.value
        let final = try await cache.read(accountID: "account-a")

        XCTAssertEqual(probe.lockHeld, true, "migration runs under the write lock", file: file, line: line)
        XCTAssertEqual(final?.payload, latest.payload, "the concurrent write survives and still verifies", file: file, line: line)
        XCTAssertFalse(exists(appContainerFile), file: file, line: line)
    }

    /// True when another descriptor (the migration's) holds the snapshot lock.
    private nonisolated static func isLockedByAnotherDescriptor(_ path: String) -> Bool {
        let fd = open(path, O_RDWR | O_CLOEXEC)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        if flock(fd, LOCK_EX | LOCK_NB) == 0 {
            flock(fd, LOCK_UN)
            return false
        }
        return errno == EWOULDBLOCK
    }

    func testNewerPrefersGenerationThenRevisionDate() {
        func make(_ generation: UInt64?, _ date: TimeInterval) -> EncryptedVaultSnapshot {
            var snapshot = EncryptedVaultSnapshot(accountID: "a", revisionDate: Date(timeIntervalSince1970: date), payload: Data())
            snapshot.integrity = generation.map { SnapshotIntegrity(version: 1, generation: $0, tag: Data()) }
            return snapshot
        }
        XCTAssertTrue(LegacySnapshotMigration.isNewer(make(3, 1), than: make(2, 9)))
        XCTAssertFalse(LegacySnapshotMigration.isNewer(make(2, 9), than: make(3, 1)))
        XCTAssertTrue(LegacySnapshotMigration.isNewer(make(2, 9), than: make(2, 1)))
        XCTAssertFalse(LegacySnapshotMigration.isNewer(make(2, 1), than: make(2, 1)), "equal copies: keep the installed one")
        XCTAssertFalse(LegacySnapshotMigration.isNewer(make(nil, 9), than: make(1, 1)), "an unverifiable copy never wins")
    }
}

/// Records what the migration hook saw; the hook runs on the cache's executor.
private nonisolated final class MigrationProbe: @unchecked Sendable {
    private let lock = NSLock()
    private var _lockHeld: Bool?
    private var _writer: Task<Void, Error>?

    var lockHeld: Bool? { lock.withLock { _lockHeld } }
    var writer: Task<Void, Error>? { lock.withLock { _writer } }

    /// Starts the concurrent writer only once, even if more than one candidate is staged.
    func record(lockHeld: Bool, startWriter: () -> Task<Void, Error>) {
        lock.withLock {
            guard _writer == nil else { return }
            _lockHeld = lockHeld
            _writer = startWriter()
        }
    }
}
