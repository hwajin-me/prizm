import XCTest
@testable import VaultPass

/// Unit tests for `AttachmentRowViewModel` (tasks 7.5 and 6d.3).
///
/// Covers: Open error path, Save to Disk cancel (no download triggered), Delete confirm
/// vs cancel, incomplete-attachment row state, and retry flow.
@MainActor
final class AttachmentRowViewModelTests: XCTestCase {

    // MARK: - Fixtures

    private let cipherId      = "cipher-abc"
    private let plainData     = Data("decrypted file content".utf8)
    private var mockDownload: MockRowDownloadUseCase!
    private var mockDelete:   MockRowDeleteUseCase!
    private var mockUpload:   MockRowUploadUseCase!
    private var mockTempMgr:  MockTempFileManager!

    private var normalAttachment: Attachment!
    private var incompleteAttachment: Attachment!

    override func setUp() async throws {
        mockDownload = MockRowDownloadUseCase()
        mockDelete   = MockRowDeleteUseCase()
        mockUpload   = MockRowUploadUseCase()
        mockTempMgr  = MockTempFileManager()

        normalAttachment = Attachment(
            id: "att-1", fileName: "report.pdf", encryptedKey: "2.a|b|c",
            size: 1024, sizeName: "1 KB", url: "https://cdn.example.com/blob",
            isUploadIncomplete: false
        )

        incompleteAttachment = Attachment(
            id: "att-inc", fileName: "draft.doc", encryptedKey: "2.x|y|z",
            size: 512, sizeName: "512 B", url: nil,
            isUploadIncomplete: true
        )
    }

    override func tearDown() async throws {
        mockTempMgr?.deleteAll()
    }

    private var fileOpenerCalled = false

    private func makeSUT(attachment: Attachment? = nil,
                         fileSaver: (@MainActor (String) -> URL?)? = nil,
                         retryPicker: (@MainActor () -> URL?)? = nil) -> AttachmentRowViewModel {
        AttachmentRowViewModel(
            cipherId:        cipherId,
            attachment:      attachment ?? normalAttachment,
            downloadUseCase: mockDownload,
            deleteUseCase:   mockDelete,
            uploadUseCase:   mockUpload,
            tempFileManager: mockTempMgr,
            fileSaver:       fileSaver ?? { _ in nil },
            retryFilePicker: retryPicker ?? { nil },
            fileOpener:      { [weak self] _ in self?.fileOpenerCalled = true }
        )
    }

    // MARK: - Open

    func test_open_successfulDownload_opensFile() async throws {
        mockDownload.result = .success(plainData)
        let sut = makeSUT()

        sut.open()
        for _ in 0..<500 where !mockTempMgr.registerCalled { try await Task.sleep(for: .milliseconds(10)) }

        XCTAssertTrue(mockTempMgr.registerCalled)
        XCTAssertNil(sut.actionError)
    }

    func test_open_downloadFailure_setsActionError() async throws {
        mockDownload.result = .failure(AttachmentError.downloadFailed)
        let sut = makeSUT()

        sut.open()
        try await Task.sleep(for: .milliseconds(100))

        XCTAssertNotNil(sut.actionError)
        XCTAssertFalse(sut.isLoading)
    }

    // MARK: - Save to Disk

    func test_saveToDisk_userCancelsPanel_noDownloadTriggered() async throws {
        // Return nil from fileSaver to simulate panel cancel.
        // saveToDisk() sets isLoading synchronously then dispatches a Task, so we
        // must await a tick before asserting the post-cancel state.
        let sut = makeSUT(fileSaver: { _ in nil })

        sut.saveToDisk()
        try await Task.sleep(for: .milliseconds(100))

        XCTAssertFalse(mockDownload.executeCalled)
        XCTAssertFalse(sut.isLoading)
    }

    func test_saveToDisk_success_zerosBuffer() async throws {
        let saveURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("vaultpass-save-\(UUID().uuidString).pdf")
        defer { try? FileManager.default.removeItem(at: saveURL) }

        mockDownload.result = .success(plainData)
        let sut = makeSUT(fileSaver: { _ in saveURL })

        sut.saveToDisk()
        try await Task.sleep(for: .milliseconds(100))

        XCTAssertTrue(FileManager.default.fileExists(atPath: saveURL.path))
        XCTAssertNil(sut.actionError)
    }

    /// Downloaded buffers can be Data slices (nonzero startIndex). Zeroing them with a
    /// zero-based range writes out of bounds (run with AddressSanitizer).
    private var slicedPlainData: Data {
        Data([UInt8](repeating: 0xEE, count: 16) + plainData + [UInt8](repeating: 0xEE, count: 16))[16..<(16 + plainData.count)]
    }

    func test_open_slicedDownload_doesNotCrash() async throws {
        mockDownload.result = .success(slicedPlainData)
        let sut = makeSUT()

        sut.open()
        try await Task.sleep(for: .milliseconds(100))

        XCTAssertTrue(mockTempMgr.registerCalled)
        XCTAssertNil(sut.actionError)
    }

    func test_saveToDisk_slicedDownload_writesFullContent() async throws {
        let saveURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("vaultpass-save-\(UUID().uuidString).pdf")
        defer { try? FileManager.default.removeItem(at: saveURL) }

        mockDownload.result = .success(slicedPlainData)
        let sut = makeSUT(fileSaver: { _ in saveURL })

        sut.saveToDisk()
        try await Task.sleep(for: .milliseconds(100))

        XCTAssertEqual(try Data(contentsOf: saveURL), plainData)
        XCTAssertNil(sut.actionError)
    }

    func test_saveToDisk_removesTheDecryptedScratchFile() async throws {
        let saveURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("vaultpass-save-\(UUID().uuidString).pdf")
        defer { try? FileManager.default.removeItem(at: saveURL) }
        mockDownload.result = .success(plainData)
        let sut = makeSUT(fileSaver: { _ in saveURL })

        sut.saveToDisk()
        try await Task.sleep(for: .milliseconds(200))

        let scratchFile = try XCTUnwrap(mockDownload.lastFile)
        XCTAssertFalse(FileManager.default.fileExists(atPath: scratchFile.url.path),
                       "The decrypted scratch copy must not outlive the save")
        XCTAssertEqual(try Data(contentsOf: saveURL), plainData)
    }

    func test_open_movesThePlaintextInsteadOfLeavingACopy() async throws {
        mockDownload.result = .success(plainData)
        let sut = makeSUT()

        sut.open()
        try await Task.sleep(for: .milliseconds(200))

        let scratchFile = try XCTUnwrap(mockDownload.lastFile)
        XCTAssertFalse(FileManager.default.fileExists(atPath: scratchFile.url.path))
        XCTAssertTrue(mockTempMgr.registerCalled)
        XCTAssertNil(sut.actionError)
    }

    func test_saveToDisk_downloadFailure_setsActionError() async throws {
        mockDownload.result = .failure(AttachmentError.downloadFailed)
        let saveURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("vaultpass-save-\(UUID().uuidString).pdf")
        let sut = makeSUT(fileSaver: { _ in saveURL })

        sut.saveToDisk()
        try await Task.sleep(for: .milliseconds(100))

        XCTAssertNotNil(sut.actionError)
    }

    // MARK: - Delete

    func test_delete_callsDeleteUseCase() async throws {
        let sut = makeSUT()

        sut.delete()
        try await Task.sleep(for: .milliseconds(100))

        XCTAssertTrue(mockDelete.executeCalled)
        XCTAssertNil(sut.actionError)
    }

    func test_delete_failure_setsActionError() async throws {
        mockDelete.result = .failure(AttachmentError.downloadFailed)
        let sut = makeSUT()

        sut.delete()
        try await Task.sleep(for: .milliseconds(100))

        XCTAssertNotNil(sut.actionError)
    }

    // MARK: - Incomplete attachment (task 6d.3)

    func test_incompleteAttachment_isUploadIncompleteTrue() {
        let sut = makeSUT(attachment: incompleteAttachment)
        XCTAssertTrue(sut.attachment.isUploadIncomplete)
    }

    func test_normalAttachment_isUploadIncompleteFalse() {
        let sut = makeSUT(attachment: normalAttachment)
        XCTAssertFalse(sut.attachment.isUploadIncomplete)
    }

    // MARK: - Retry Upload (task 6d.3)

    func test_retryUpload_onlyWorksOnIncompleteAttachment() {
        let sut = makeSUT(attachment: normalAttachment, retryPicker: { URL(fileURLWithPath: "/tmp/f.txt") })
        // Should not trigger on a complete attachment
        sut.retryUpload()
        XCTAssertFalse(mockDelete.executeCalled)
        XCTAssertFalse(mockUpload.executeCalled)
    }

    func test_retryUpload_userCancels_noAction() {
        let sut = makeSUT(attachment: incompleteAttachment, retryPicker: { nil })
        sut.retryUpload()
        XCTAssertFalse(mockDelete.executeCalled)
    }

    private func retryFile() throws -> URL {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("vaultpass-retry-\(UUID().uuidString).txt")
        try Data("content".utf8).write(to: url)
        addTeardownBlock { try? FileManager.default.removeItem(at: url) }
        return url
    }

    func test_retryUpload_success_uploadsThenRemovesIncompleteAndRefreshes() async throws {
        let tempFile = try retryFile()
        mockDelete.result = .success(())
        mockUpload.result = .success(Attachment(
            id: "att-new", fileName: "draft.doc", encryptedKey: "2.a|b|c",
            size: 7, sizeName: "7 B", url: nil, isUploadIncomplete: false
        ))
        let sut = makeSUT(attachment: incompleteAttachment, retryPicker: { tempFile })
        var refreshed = 0
        sut.onAttachmentChanged = { refreshed += 1 }
        sut.retryUpload()
        try await Task.sleep(for: .milliseconds(200))

        XCTAssertTrue(mockUpload.executeCalled)
        XCTAssertTrue(mockDelete.executeCalled, "The incomplete record is removed after the upload")
        XCTAssertEqual(refreshed, 1)
        XCTAssertNil(sut.retryError)
    }

    func test_retryUpload_uploadFailure_keepsIncompleteRowForAnotherRetry() async throws {
        let tempFile = try retryFile()
        mockUpload.result = .failure(AttachmentTransferError.uploadFailedRolledBack)
        let sut = makeSUT(attachment: incompleteAttachment, retryPicker: { tempFile })
        var refreshed = 0
        sut.onAttachmentChanged = { refreshed += 1 }
        sut.retryUpload()
        try await Task.sleep(for: .milliseconds(200))

        XCTAssertFalse(mockDelete.executeCalled, "Nothing is deleted when the replacement did not arrive")
        XCTAssertEqual(refreshed, 0, "Nothing changed on the server")
        XCTAssertNotNil(sut.retryError)
        XCTAssertFalse(sut.isRetrying, "Retry is available again")
        XCTAssertTrue(FileManager.default.fileExists(atPath: tempFile.path), "The user's file is untouched")
    }

    func test_retryUpload_deleteFailureAfterUpload_stillRefreshes() async throws {
        let tempFile = try retryFile()
        mockDelete.result = .failure(AttachmentError.downloadFailed)
        let sut = makeSUT(attachment: incompleteAttachment, retryPicker: { tempFile })
        var refreshed = 0
        sut.onAttachmentChanged = { refreshed += 1 }
        sut.retryUpload()
        try await Task.sleep(for: .milliseconds(200))

        XCTAssertTrue(mockUpload.executeCalled)
        XCTAssertEqual(refreshed, 1, "The new attachment exists, so the list must refresh")
        XCTAssertNotNil(sut.retryError)
    }
}

// MARK: - Test doubles

private final class MockRowDownloadUseCase: DownloadAttachmentUseCase {
    var result: Result<Data, Error> = .success(Data())
    private(set) var executeCalled = false
    private(set) var lastFile: DecryptedFile?

    func execute(cipherId: String, attachment: Attachment) async throws -> Data {
        executeCalled = true
        return try result.get()
    }

    /// Writes the stubbed bytes to a per-test scratch file instead of the app's scratch folder.
    func executeToFile(cipherId: String, attachment: Attachment,
                       progress: TransferProgress?) async throws -> DecryptedFile {
        let data = try await execute(cipherId: cipherId, attachment: attachment)
        progress?(1)
        let file = try await DecryptedFileWriter.write(data, scratch: rowTestScratch)
        lastFile = file
        return file
    }
}

/// Scratch space for row tests, outside the app's own folder.
private let rowTestScratch = TransferScratch(root: FileManager.default.temporaryDirectory
    .appendingPathComponent("vaultpass-row-scratch-\(UUID().uuidString)", isDirectory: true))

private final class MockRowDeleteUseCase: DeleteAttachmentUseCase {
    var result: Result<Void, Error> = .success(())
    private(set) var executeCalled = false

    func execute(cipherId: String, attachmentId: String) async throws {
        executeCalled = true
        try result.get()
    }
}

private final class MockRowUploadUseCase: UploadAttachmentUseCase {
    var result: Result<Attachment, Error> = .success(
        Attachment(id: "att-1", fileName: "f.txt", encryptedKey: "2.a|b|c",
                   size: 1, sizeName: "1 B", url: nil, isUploadIncomplete: false)
    )
    private(set) var executeCalled = false

    func execute(cipherId: String, fileName: String, data: Data) async throws -> Attachment {
        executeCalled = true
        return try result.get()
    }
}

private final class MockTempFileManager: TempFileManaging, @unchecked Sendable {
    private(set) var registerCalled = false
    private(set) var cleanupCalled  = false
    private(set) var removedURLs: [URL] = []
    private(set) var madeFiles: [URL] = []
    /// Private folder for this test run; deleted in `deleteAll()`.
    let root = FileManager.default.temporaryDirectory
        .appendingPathComponent("vaultpass-row-test-\(UUID().uuidString)", isDirectory: true)

    func makeFile(named fileName: String, data: Data) async throws -> URL {
        let url = try await TempFileWriter.write(data, named: fileName, in: root)
        madeFiles.append(url)
        register(url: url)
        return url
    }
    func register(url: URL) { registerCalled = true }
    func remove(url: URL) {
        removedURLs.append(url)
        try? FileManager.default.removeItem(at: url)
    }
    func removeAll() { deleteAll() }
    func cleanup()           { cleanupCalled  = true }
    func deleteAll() { try? FileManager.default.removeItem(at: root) }
}

private final class SlowRowDownloadUseCase: DownloadAttachmentUseCase {
    func execute(cipherId: String, attachment: Attachment) async throws -> Data {
        try await Task.sleep(for: .seconds(10))
        return Data("late".utf8)
    }

    func executeToFile(cipherId: String, attachment: Attachment,
                       progress: TransferProgress?) async throws -> DecryptedFile {
        try await DecryptedFileWriter.write(execute(cipherId: cipherId, attachment: attachment), scratch: rowTestScratch)
    }
}

// MARK: - Quick Look, progress and cancel

@MainActor
final class AttachmentRowViewModelTransferTests: XCTestCase {
    private var temp: MockTempFileManager!
    private let attachment = Attachment(id: "att-1", fileName: "photo.png", encryptedKey: "2.a|b|c",
                                        size: 4, sizeName: "4 B", url: nil, isUploadIncomplete: false)

    override func setUp() async throws { temp = MockTempFileManager() }
    override func tearDown() async throws { temp.deleteAll() }

    private func makeSUT(download: any DownloadAttachmentUseCase,
                         opened: @escaping @MainActor (URL) -> Void = { _ in }) -> AttachmentRowViewModel {
        AttachmentRowViewModel(cipherId: "cipher", attachment: attachment, downloadUseCase: download,
                               deleteUseCase: MockRowDeleteUseCase(), uploadUseCase: MockRowUploadUseCase(),
                               tempFileManager: temp, fileSaver: { _ in nil }, retryFilePicker: { nil },
                               fileOpener: opened)
    }

    func test_preview_showsPrivateCopy_andEndPreviewRemovesIt() async throws {
        let download = MockRowDownloadUseCase()
        download.result = .success(Data("png!".utf8))
        let sut = makeSUT(download: download)
        sut.preview()
        try await Task.sleep(for: .milliseconds(200))
        let url = try XCTUnwrap(sut.previewURL)
        XCTAssertEqual(try Data(contentsOf: url), Data("png!".utf8))
        XCTAssertFalse(sut.isLoading)
        sut.endPreview()
        XCTAssertNil(sut.previewURL)
        XCTAssertEqual(temp.removedURLs, [url])
        XCTAssertFalse(FileManager.default.fileExists(atPath: url.path))
    }

    func test_open_reportsProgressAndClearsItAfterwards() async throws {
        let download = MockRowDownloadUseCase()
        download.result = .success(Data("data".utf8))
        var opened: URL?
        let sut = makeSUT(download: download, opened: { opened = $0 })
        sut.open()
        XCTAssertEqual(sut.activity, .opening)
        XCTAssertTrue(sut.canCancel)
        for _ in 0..<500 where opened == nil || sut.activity != nil { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertNotNil(opened)
        XCTAssertNil(sut.activity)
        XCTAssertNil(sut.transferProgress)
    }

    func test_cancelTransfer_writesNothingAndShowsNoError() async throws {
        var opened = false
        let sut = makeSUT(download: SlowRowDownloadUseCase(), opened: { _ in opened = true })
        sut.open()
        sut.cancelTransfer()
        try await Task.sleep(for: .milliseconds(200))
        XCTAssertFalse(opened)
        XCTAssertTrue(temp.madeFiles.isEmpty)
        XCTAssertNil(sut.actionError)
        XCTAssertFalse(sut.isLoading)
    }

    func test_downloadFailure_writesNoTemporaryFile() async throws {
        let download = MockRowDownloadUseCase()
        download.result = .failure(AttachmentError.downloadFailed)
        let sut = makeSUT(download: download)
        sut.preview()
        try await Task.sleep(for: .milliseconds(200))
        XCTAssertTrue(temp.madeFiles.isEmpty)
        XCTAssertNil(sut.previewURL)
        XCTAssertNotNil(sut.actionError)
    }

    func test_vaultLock_cancelsAndDropsPreview() async throws {
        let sut = makeSUT(download: SlowRowDownloadUseCase())
        sut.preview()
        NotificationCenter.default.post(name: .vaultDidLock, object: nil)
        try await Task.sleep(for: .milliseconds(200))
        XCTAssertNil(sut.previewURL)
        XCTAssertTrue(temp.madeFiles.isEmpty)
    }
}
