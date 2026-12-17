import XCTest
@testable import VaultPass

/// Sidebar Send list and Send editor rules. Unrun when written (no build allowed in the worker).
@MainActor
final class SendListViewModelTests: XCTestCase {
    private func send(_ id: String, kind: SendKind = .text, accessCount: Int = 0) -> TextSend {
        var send = TextSend(id: id, name: "Send \(id)", link: URL(string: "https://vault.example/#/send/\(id)/key")!)
        send.kind = kind
        send.accessCount = accessCount
        return send
    }

    func testRefreshShowsUnreadableCountAndClearDropsLateAnswers() async {
        let fake = FakeSendUseCase()
        fake.report = SendList(sends: [send("a")], unreadableCount: 2)
        let sut = SendListViewModel(useCase: fake, copyToClipboard: { _ in })
        await sut.refresh()
        XCTAssertEqual(sut.sends.map(\.id), ["a"])
        XCTAssertEqual(sut.unreadableCount, 2)

        fake.delay = .milliseconds(300)
        let refresh = Task { await sut.refresh() }
        try? await Task.sleep(for: .milliseconds(50)) // let the request start
        sut.clear()
        await refresh.value
        XCTAssertTrue(sut.sends.isEmpty, "A list that arrives after lock must be ignored")
        XCTAssertEqual(sut.unreadableCount, 0)
    }

    func testListFailureIsShownNotOnlyLogged() async {
        let fake = FakeSendUseCase()
        fake.error = APIError.httpError(statusCode: 500, body: "")
        let sut = SendListViewModel(useCase: fake, copyToClipboard: { _ in })
        await sut.refresh()
        XCTAssertNotNil(sut.errorMessage)
    }

    func testCopyLinkGoesThroughInjectedClipboardOwner() {
        var copied: [String] = []
        let sut = SendListViewModel(useCase: FakeSendUseCase(), copyToClipboard: { copied.append($0) })
        sut.copyLink(send("a"))
        XCTAssertEqual(copied, ["https://vault.example/#/send/a/key"])
    }

    func testDisableSendPolicyBlocksCreatingWithItsReason() async {
        let fake = FakeSendUseCase()
        let sut = SendListViewModel(useCase: fake, copyToClipboard: { _ in })
        let create = SendEditorModel(mode: .create, actions: sut.editorActions)
        create.policies = { EffectivePolicies(sendDisabled: true) }
        create.name = "Note"
        create.text = "t"
        XCTAssertEqual(create.editBlockedReason, PolicyEvaluator.sendDisabledMessage)
        create.submit()
        try? await Task.sleep(for: .milliseconds(100))
        XCTAssertNil(fake.created, "Nothing reaches the server")
        XCTAssertEqual(create.errorMessage, PolicyEvaluator.sendDisabledMessage)

        create.policies = { .none }
        XCTAssertNil(create.editBlockedReason)
    }

    func testEditorValidationAndAccessLimitFloor() {
        let sut = SendListViewModel(useCase: FakeSendUseCase(), copyToClipboard: { _ in })
        let create = SendEditorModel(mode: .create, actions: sut.editorActions)
        create.name = "Note"
        XCTAssertEqual(create.validationMessage, "Enter the text to share.")
        create.kind = .file
        XCTAssertEqual(create.validationMessage, "Choose a file to share.")
        create.submit()
        XCTAssertNotNil(create.visibleValidationMessage, "Validation shows after the first attempt")

        let edit = SendEditorModel(mode: .edit(send("b", accessCount: 5)), actions: sut.editorActions)
        edit.text = "t"
        edit.limitEnabled = true
        edit.limit = 2
        XCTAssertEqual(edit.validationMessage, "The access limit cannot be lower than the 5 accesses so far.")
    }

    func testEditorRejectsFoldersAndOversizedFiles() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("vaultpass-send-ui-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let list = SendListViewModel(useCase: FakeSendUseCase(), copyToClipboard: { _ in })
        let sut = SendEditorModel(mode: .create, actions: list.editorActions)
        sut.chooseFile(folder)
        XCTAssertNil(sut.fileURL)
        XCTAssertNotNil(sut.fileError)

        let big = folder.appendingPathComponent("big.bin")
        FileManager.default.createFile(atPath: big.path, contents: nil)
        let handle = try FileHandle(forWritingTo: big)
        try handle.truncate(atOffset: UInt64(SendLimits.maximumFileBytes + 1))
        try handle.close()
        sut.chooseFile(big)
        XCTAssertNil(sut.fileURL)
        XCTAssertEqual(sut.fileError, SendError.fileTooLarge(limitBytes: SendLimits.maximumFileBytes).localizedDescription)

        let small = folder.appendingPathComponent("ok.txt")
        try Data("hi".utf8).write(to: small)
        sut.chooseFile(small)
        XCTAssertEqual(sut.fileURL, small)
        XCTAssertEqual(sut.name, "ok.txt", "An empty name defaults to the file name")
    }

    func testCreateShowsLinkAndClearsSecrets() async throws {
        let fake = FakeSendUseCase()
        fake.created = send("new")
        let sut = SendListViewModel(useCase: fake, copyToClipboard: { _ in })
        let editor = SendEditorModel(mode: .create, actions: sut.editorActions)
        editor.name = "N"
        editor.text = "secret"
        editor.password = "pw"
        editor.submit()
        try await Task.sleep(for: .milliseconds(200))
        XCTAssertEqual(editor.created?.id, "new")
        XCTAssertEqual(editor.password, "")
        XCTAssertEqual(editor.text, "", "The shared plaintext is not kept on the result screen")
        XCTAssertEqual(fake.lastDraft?.password, "pw")
        XCTAssertEqual(sut.sends.map(\.id), ["new"])
    }

    func testCancelWhileIdleClosesAndWhileBusyStopsFirst() async throws {
        let fake = FakeSendUseCase()
        fake.delay = .seconds(10)
        let list = SendListViewModel(useCase: fake, copyToClipboard: { _ in })
        let editor = SendEditorModel(mode: .create, actions: list.editorActions)
        editor.name = "N"
        editor.text = "t"
        editor.submit()
        XCTAssertTrue(editor.busy)
        editor.cancel()
        try await Task.sleep(for: .milliseconds(200))
        XCTAssertFalse(editor.busy)
        XCTAssertFalse(editor.isFinished, "The first Escape only stops the transfer")
        editor.cancel()
        XCTAssertTrue(editor.isFinished)
        withExtendedLifetime(list) {}
    }

    func testListReadBeforeADeleteDoesNotBringTheSendBack() async throws {
        let fake = FakeSendUseCase()
        fake.report = SendList(sends: [send("a"), send("b")], unreadableCount: 0)
        let sut = SendListViewModel(useCase: fake, copyToClipboard: { _ in })
        await sut.refresh()
        fake.delay = .milliseconds(200)
        let staleRefresh = Task { await sut.refresh() }   // Reads the list with "a" in it.
        try await Task.sleep(for: .milliseconds(50))
        fake.delay = .zero
        await sut.delete(send("a"))
        await staleRefresh.value
        XCTAssertEqual(sut.sends.map(\.id), ["b"], "A list read before the delete must not restore it")
        XCTAssertFalse(sut.isLoading)
    }

    func testLockClearsUnsavedTextOfANewSend() {
        let editor = SendEditorModel(mode: .create, actions: SendListViewModel(useCase: FakeSendUseCase(),
                                                                               copyToClipboard: { _ in }).editorActions)
        editor.text = "secret"
        editor.handleVaultLock()
        XCTAssertEqual(editor.text, "")
        XCTAssertTrue(editor.isFinished)
    }

    func testDetailsArrivingAfterLockDoNotRestorePlaintext() async throws {
        let fake = FakeSendUseCase()
        fake.delay = .milliseconds(200)
        let list = SendListViewModel(useCase: fake, copyToClipboard: { _ in })
        let editor = SendEditorModel(mode: .edit(send("e")), actions: list.editorActions)
        let load = Task { await editor.loadDetails() }
        try await Task.sleep(for: .milliseconds(50))
        editor.handleVaultLock()
        await load.value
        XCTAssertEqual(editor.text, "", "Late details must not refill a locked editor")
        XCTAssertNil(editor.errorMessage)
        withExtendedLifetime(list) {}
    }

    // MARK: - Access rules in the editor

    func testEditorShowsEmailRestrictionAndHidesPassword() {
        var restricted = send("r")
        restricted.access = .emails(["a@example.com"])
        let editor = SendEditorModel(mode: .edit(restricted), actions: SendListViewModel(useCase: FakeSendUseCase(),
                                                                                       copyToClipboard: { _ in }).editorActions)
        XCTAssertFalse(editor.canEditPassword)
        XCTAssertEqual(editor.accessSummary?.contains("a@example.com"), true)
        XCTAssertNil(editor.editBlockedReason)
    }

    func testBlockedSendCannotBeSaved() async throws {
        let fake = FakeSendUseCase()
        var blocked = send("b")
        blocked.editBlockedReason = "Cannot keep these rules."
        let list = SendListViewModel(useCase: fake, copyToClipboard: { _ in })
        let editor = SendEditorModel(mode: .edit(blocked), actions: list.editorActions)
        editor.name = "Renamed"
        editor.text = "t"
        editor.submit()
        XCTAssertFalse(editor.busy)
        XCTAssertEqual(editor.errorMessage, "Cannot keep these rules.")
        try await Task.sleep(for: .milliseconds(50))
        XCTAssertNil(fake.lastDraft, "Nothing may reach the server")
    }

    // MARK: - Download confirmation

    func testDownloadAsksFirstAndPassesTheShownCount() async throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("vaultpass-sendvm-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let fake = FakeSendUseCase()
        fake.downloadFolder = folder
        var file = send("f", kind: .file, accessCount: 2)
        file.maxAccessCount = 3
        fake.detailsSend = file
        let list = SendListViewModel(useCase: fake, copyToClipboard: { _ in })
        let editor = SendEditorModel(mode: .edit(file), actions: list.editorActions)

        editor.requestDownload()
        XCTAssertEqual(editor.downloadConfirmation?.contains("last access"), true)
        XCTAssertTrue(fake.consents.isEmpty, "Nothing is downloaded before the user confirms")
        editor.cancelDownloadConfirmation()
        XCTAssertNil(editor.downloadConfirmation)
        XCTAssertTrue(fake.consents.isEmpty)

        editor.requestDownload()
        editor.confirmDownload()
        try await Task.sleep(for: .milliseconds(200))
        XCTAssertEqual(fake.consents, [SendDownloadConsent(remainingAccesses: 1)])
        let exported = try XCTUnwrap(editor.exportFile)
        XCTAssertTrue(FileManager.default.fileExists(atPath: exported.url.path))
        editor.finishExport(error: nil)
        XCTAssertNil(editor.exportFile)
        try await Task.sleep(for: .milliseconds(200))   // Shredding runs off the main actor.
        XCTAssertFalse(FileManager.default.fileExists(atPath: exported.url.path), "Plaintext removed after export")
        withExtendedLifetime(list) {}
    }

    func testNoDownloadWhenNoAccessesLeft() {
        var file = send("f", kind: .file, accessCount: 3)
        file.maxAccessCount = 3
        let fake = FakeSendUseCase()
        let editor = SendEditorModel(mode: .edit(file), actions: SendListViewModel(useCase: fake, copyToClipboard: { _ in }).editorActions)
        XCTAssertFalse(editor.hasAccessesLeft)
        editor.requestDownload()
        XCTAssertNil(editor.downloadConfirmation)
        XCTAssertNotNil(editor.errorMessage)
        XCTAssertTrue(fake.consents.isEmpty)
    }

    func testUnlimitedSendStillConfirmsTheAccess() {
        let file = send("f", kind: .file)
        let editor = SendEditorModel(mode: .edit(file), actions: SendListViewModel(useCase: FakeSendUseCase(),
                                                                                   copyToClipboard: { _ in }).editorActions)
        editor.requestDownload()
        XCTAssertEqual(editor.downloadConfirmation?.contains("one access"), true)
    }
}

private final class FakeSendUseCase: TextSendUseCase, @unchecked Sendable {
    var report = SendList(sends: [], unreadableCount: 0)
    var error: Error?
    var delay: Duration = .zero
    var created: TextSend?
    var lastDraft: TextSendDraft?

    private func wait() async throws {
        if delay > .zero { try await Task.sleep(for: delay) }
        if let error { throw error }
    }

    func list() async throws -> [TextSend] { try await listReport().sends }
    func listReport() async throws -> SendList { try await wait(); return report }
    func create(_ draft: TextSendDraft) async throws -> TextSend {
        lastDraft = draft
        try await wait()
        guard let created else { throw SendError.wrongKind }
        return created
    }
    func createFile(_ draft: TextSendDraft, fileURL: URL, progress: (@Sendable (Double) -> Void)?) async throws -> TextSend {
        try await create(draft)
    }
    func details(id: String) async throws -> SendDetails {
        try await wait()
        return SendDetails(send: detailsSend ?? TextSend(id: id, name: "n", link: URL(string: "https://x.example")!),
                           text: "t")
    }
    func update(id: String, _ draft: TextSendDraft) async throws -> TextSend {
        lastDraft = draft
        try await wait()
        return TextSend(id: id, name: draft.name, link: URL(string: "https://x.example")!)
    }
    func delete(id: String) async throws { try await wait() }
    var detailsSend: TextSend?
    var consents: [SendDownloadConsent] = []
    var downloadFolder: URL?

    func downloadFile(id: String, password: String?, consent: SendDownloadConsent,
                      progress: (@Sendable (Double) -> Void)?) async throws -> (fileName: String, file: DecryptedFile) {
        consents.append(consent)
        try await wait()
        let folder = try XCTUnwrap(downloadFolder)
        let url = folder.appendingPathComponent(UUID().uuidString)
        try Data("plain".utf8).write(to: url)
        return ("f", DecryptedFile(url: url, byteCount: 5))
    }
}
