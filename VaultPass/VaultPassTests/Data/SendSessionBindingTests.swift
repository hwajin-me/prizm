import XCTest
@testable import VaultPass

/// Codex finding: a Send encrypted with account A's keys must never be sent with account B's
/// credentials after a switch during encryption or upload, and nothing may be rolled back
/// on B. Mocks and fixed test keys only.
@MainActor
final class SendSessionBindingTests: XCTestCase {
    private let accountA = CryptoKeys(encryptionKey: Data(repeating: 1, count: 32), macKey: Data(repeating: 2, count: 32))
    private let accountB = CryptoKeys(encryptionKey: Data(repeating: 3, count: 32), macKey: Data(repeating: 4, count: 32))
    private var api: MockVaultPassAPIClient!
    private var crypto: MockVaultPassCryptoService!
    private var folder: URL!

    override func setUp() async throws {
        api = MockVaultPassAPIClient()
        await api.setBaseURL(URL(string: "https://vault.example.com")!)
        crypto = MockVaultPassCryptoService()
        crypto.stubbedVaultKeys = accountA
        await crypto.unlockWith(keys: accountA)
        folder = FileManager.default.temporaryDirectory.appendingPathComponent("vaultpass-send-session-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    }

    override func tearDown() async throws {
        try? FileManager.default.removeItem(at: folder)
    }

    /// `switchDuringSetup`: the switch happens after the keys were captured (the web vault
    /// URL lookup is the first suspension after that), i.e. before any request goes out.
    private func makeUseCase(switchDuringSetup: Bool) -> TextSendUseCaseImpl {
        let crypto = self.crypto!, other = accountB
        return TextSendUseCaseImpl(api: api, crypto: crypto, accessState: VaultAccessState(),
                                   scratch: TransferScratch(root: folder.appendingPathComponent("scratch")),
                                   webVaultURL: {
                                       if switchDuringSetup { await Self.switchAccount(crypto, to: other) }
                                       return URL(string: "https://vault.example.com")!
                                   })
    }

    /// Lock, then unlock as another account, as RootViewModel.switchAccount does.
    nonisolated private static func switchAccount(_ crypto: MockVaultPassCryptoService, to keys: CryptoKeys) async {
        await crypto.lockVault()
        await crypto.unlockWith(keys: keys)
    }

    /// `VaultError` is not Equatable (associated values), so match the case.
    private func assertVaultLocked(_ error: Error, file: StaticString = #filePath, line: UInt = #line) {
        guard case VaultError.vaultLocked? = error as? VaultError else {
            return XCTFail("Expected VaultError.vaultLocked, got \(error)", file: file, line: line)
        }
    }

    private func file() throws -> URL {
        let url = folder.appendingPathComponent("a.txt")
        try Data(repeating: 0x41, count: 4).write(to: url)
        return url
    }

    func testSwitchBeforeCreatingAFileSend_sendsNothing() async throws {
        let useCase = makeUseCase(switchDuringSetup: true)
        do {
            _ = try await useCase.createFile(TextSendDraft(name: "A", text: ""), fileURL: try file(), progress: nil)
            XCTFail("A Send encrypted for account A must not be created as account B")
        } catch { assertVaultLocked(error) }
        XCTAssertNil(api.lastFileSendRequest)
        XCTAssertTrue(api.sends.isEmpty)
    }

    func testSwitchBeforeCreatingATextSend_sendsNothing() async throws {
        let useCase = makeUseCase(switchDuringSetup: true)
        do {
            _ = try await useCase.create(TextSendDraft(name: "A", text: "secret"))
            XCTFail("A Send encrypted for account A must not be created as account B")
        } catch { assertVaultLocked(error) }
        XCTAssertTrue(api.sends.isEmpty)
    }

    func testSwitchAfterCreateBeforeUpload_uploadsAndRollsBackNothing() async throws {
        let useCase = makeUseCase(switchDuringSetup: false)
        let crypto = self.crypto!, other = accountB
        api.afterCreateFileSend = { await Self.switchAccount(crypto, to: other) }
        do {
            _ = try await useCase.createFile(TextSendDraft(name: "A", text: ""), fileURL: try file(), progress: nil)
            XCTFail("The upload must stop after the switch")
        } catch { assertVaultLocked(error) }
        XCTAssertNil(api.lastUploadedSendBlob, "A's file is not uploaded with B's credentials")
        XCTAssertEqual(api.deletedSendIds, [], "no rollback request goes out as account B")
    }

    func testUnchangedSession_stillRollsBackAFailedUpload() async throws {
        let useCase = makeUseCase(switchDuringSetup: false)
        api.uploadSendFileShouldThrow = APIError.httpError(statusCode: 500, body: "")
        do {
            _ = try await useCase.createFile(TextSendDraft(name: "A", text: ""), fileURL: try file(), progress: nil)
            XCTFail("Failed upload reported success")
        } catch { XCTAssertEqual(error as? SendError, .uploadFailedRolledBack) }
        XCTAssertEqual(api.deletedSendIds, ["file-send-id"])
    }
}
