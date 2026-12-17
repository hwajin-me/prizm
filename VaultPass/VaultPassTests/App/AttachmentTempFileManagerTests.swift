import XCTest
@testable import VaultPass

/// Unit tests for `AttachmentTempFileManager` (task 7.2c).
///
/// Every test uses its own temporary folder, never the app's real attachment folder.
/// `register(url:deleteAfter:)` controls cleanup timing without sleeping.
@MainActor
final class AttachmentTempFileManagerTests: XCTestCase {

    private var sut: AttachmentTempFileManager!
    private var root: URL!

    override func setUp() async throws {
        root = FileManager.default.temporaryDirectory
            .appendingPathComponent("vaultpass-tmptest-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        sut = AttachmentTempFileManager(directory: root, observeLifecycle: false)
    }

    override func tearDown() async throws {
        sut = nil
        try? FileManager.default.removeItem(at: root)
    }

    // MARK: - Helpers

    /// Creates a real file inside the test folder.
    private func makeTempFile(content: String = "sensitive content") -> URL {
        let url = root.appendingPathComponent("vaultpass-tmptest-\(UUID().uuidString).txt")
        try? Data(content.utf8).write(to: url)
        return url
    }

    // MARK: - register

    func test_register_fileStillExistsBeforeCleanup() {
        let url = makeTempFile()
        sut.register(url: url)
        sut.cleanup()
        XCTAssertTrue(FileManager.default.fileExists(atPath: url.path),
                      "Opened files are not removed on a timer; another app may still read them")
    }

    // MARK: - cleanup — deadlines

    func test_cleanup_deletesFilesPastDeadline() {
        let url = makeTempFile()
        sut.register(url: url, deleteAfter: Date().addingTimeInterval(-1))
        sut.cleanup()
        XCTAssertFalse(FileManager.default.fileExists(atPath: url.path))
    }

    func test_cleanup_leavesFilesNotYetExpired() {
        let url = makeTempFile()
        sut.register(url: url, deleteAfter: Date().addingTimeInterval(30))
        sut.cleanup()
        XCTAssertTrue(FileManager.default.fileExists(atPath: url.path))
    }

    func test_cleanup_mixedDeadlines_onlyDeletesExpired() {
        let expiredURL = makeTempFile(content: "expired")
        let freshURL   = makeTempFile(content: "fresh")
        sut.register(url: expiredURL, deleteAfter: Date().addingTimeInterval(-1))
        sut.register(url: freshURL,   deleteAfter: Date().addingTimeInterval(30))
        sut.cleanup()
        XCTAssertFalse(FileManager.default.fileExists(atPath: expiredURL.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: freshURL.path))
    }

    func test_cleanup_idempotent_doesNotCrashOnMissingFile() {
        let url = makeTempFile()
        sut.register(url: url, deleteAfter: Date().addingTimeInterval(-1))
        sut.cleanup()
        sut.cleanup()
        XCTAssertFalse(FileManager.default.fileExists(atPath: url.path))
    }

    // MARK: - makeFile / remove / removeAll

    func test_makeFile_writesPrivateCopyInsideFolderKeepingName() async throws {
        let url = try await sut.makeFile(named: "report.pdf", data: Data("plaintext".utf8))
        XCTAssertEqual(url.lastPathComponent, "report.pdf")
        XCTAssertEqual(url.deletingLastPathComponent().deletingLastPathComponent().standardizedFileURL,
                       root.standardizedFileURL)
        XCTAssertEqual(try Data(contentsOf: url), Data("plaintext".utf8))
        let permissions = try FileManager.default.attributesOfItem(atPath: url.path)[.posixPermissions] as? Int
        XCTAssertEqual(permissions, 0o600)
    }

    func test_makeFile_cannotEscapeFolderWithPathInName() async throws {
        let url = try await sut.makeFile(named: "../../evil.txt", data: Data("x".utf8))
        XCTAssertEqual(url.lastPathComponent, "evil.txt")
        XCTAssertTrue(url.standardizedFileURL.path.hasPrefix(root.standardizedFileURL.path))
    }

    func test_remove_deletesFileAndItsFolder() async throws {
        let url = try await sut.makeFile(named: "preview.png", data: Data("plaintext".utf8))
        sut.remove(url: url)
        XCTAssertFalse(FileManager.default.fileExists(atPath: url.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: url.deletingLastPathComponent().path))
    }

    func test_removeAll_deletesEveryTrackedFile() async throws {
        let first = try await sut.makeFile(named: "a.txt", data: Data("a".utf8))
        let second = try await sut.makeFile(named: "b.txt", data: Data("b".utf8))
        sut.removeAll()
        XCTAssertFalse(FileManager.default.fileExists(atPath: first.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: second.path))
    }

    // MARK: - Next launch

    func test_init_purgesLeftoversFromEarlierRun() async throws {
        let leftover = try await sut.makeFile(named: "crash.txt", data: Data("left behind".utf8))
        sut = AttachmentTempFileManager(directory: root, observeLifecycle: false)
        XCTAssertFalse(FileManager.default.fileExists(atPath: leftover.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: leftover.deletingLastPathComponent().path))
    }

    // MARK: - Lock

    func test_vaultLock_removesFiles() async throws {
        let scratch = TransferScratch(root: root.appendingPathComponent("scratch", isDirectory: true))
        let observed = AttachmentTempFileManager(directory: root.appendingPathComponent("opened", isDirectory: true),
                                                 observeLifecycle: true, transferScratch: scratch)
        let url = try await observed.makeFile(named: "locked.txt", data: Data("secret".utf8))
        let scratchFile = try scratch.makeFolder().appendingPathComponent("plaintext")
        try Data("decrypted".utf8).write(to: scratchFile)
        NotificationCenter.default.post(name: .vaultDidLock, object: nil)
        XCTAssertFalse(FileManager.default.fileExists(atPath: url.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: scratchFile.path), "Lock also purges transfer scratch")
    }

    // MARK: - Non-blocking removal

    func test_remove_unlinksAtOnceAndZeroFillsInTheBackground() async throws {
        let size = 4 * 1024 * 1024 + 3
        let url = try await sut.makeFile(named: "large.bin", data: Data(repeating: 0x42, count: size))
        let reader = try FileHandle(forReadingFrom: url)   // e.g. Quick Look still holding it
        defer { try? reader.close() }
        sut.remove(url: url)
        XCTAssertFalse(FileManager.default.fileExists(atPath: url.path), "UI access is revoked immediately")
        XCTAssertFalse(FileManager.default.fileExists(atPath: url.deletingLastPathComponent().path))
        TransferScratch.waitForScrubbing()
        let contents = try XCTUnwrap(reader.readToEnd())
        XCTAssertEqual(contents.count, size)
        XCTAssertTrue(contents.allSatisfy { $0 == 0 })
    }
}
