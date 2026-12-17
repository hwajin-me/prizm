import XCTest
@testable import Prizm

/// Codex finding: an attachment encrypted for account A must not be uploaded, rolled back or
/// cached as account B after a switch during the upload (B may have a same-ID cipher).
@MainActor
final class AttachmentSessionBindingTests: XCTestCase {
    private let cipherId = "same-id-on-both-accounts"
    private let cipherKey = Data(repeating: 0xAB, count: 32) + Data(repeating: 0xCD, count: 32)
    private var api: MockPrizmAPIClient!
    private var vault: MockVaultRepository!
    private var crypto: PrizmCryptoServiceImpl!
    private var scratchRoot: URL!
    private var sut: AttachmentRepositoryImpl!

    override func setUp() async throws {
        api = MockPrizmAPIClient()
        vault = MockVaultRepository()
        crypto = PrizmCryptoServiceImpl()
        await crypto.unlockWith(keys: CryptoKeys(encryptionKey: Data(repeating: 1, count: 32),
                                                 macKey: Data(repeating: 2, count: 32)))
        scratchRoot = FileManager.default.temporaryDirectory.appendingPathComponent("prizm-att-session-\(UUID().uuidString)")
        sut = AttachmentRepositoryImpl(apiClient: api, crypto: crypto, vaultRepository: vault,
                                       scratch: TransferScratch(root: scratchRoot))
        let item = VaultItem(id: cipherId, name: "Item", isFavorite: false, isDeleted: false,
                             creationDate: Date(), revisionDate: Date(),
                             content: .secureNote(SecureNoteContent(notes: nil, customFields: [])), attachments: [])
        await vault.populate(items: [item], folders: [], organizations: [], collections: [], syncedAt: Date())
    }

    override func tearDown() async throws {
        if let scratchRoot { try? FileManager.default.removeItem(at: scratchRoot) }
    }

    func testSwitchAfterRegistering_uploadsRollsBackAndCachesNothing() async throws {
        let crypto = self.crypto!
        api.afterCreateAttachmentMetadata = {
            // Lock, then unlock as account B, as an account switch does.
            await crypto.lockVault()
            await crypto.unlockWith(keys: CryptoKeys(encryptionKey: Data(repeating: 3, count: 32),
                                                     macKey: Data(repeating: 4, count: 32)))
        }
        do {
            _ = try await sut.upload(cipherId: cipherId, fileName: "a.txt", data: Data("A".utf8), cipherKey: cipherKey)
            XCTFail("The upload must stop after the switch")
        } catch {
            guard case VaultError.vaultLocked? = error as? VaultError else {
                return XCTFail("Expected VaultError.vaultLocked, got \(error)")
            }
        }
        XCTAssertNil(api.lastUploadedBlob, "A's blob is not uploaded with B's credentials")
        XCTAssertEqual(api.deleteAttachmentCallCount, 0, "no rollback goes out as account B")
        let cached = try await vault.itemDetail(id: cipherId)
        XCTAssertTrue(cached.attachments.isEmpty, "B's cache is not patched with A's attachment")
    }

    func testUnchangedSession_uploadsAndCaches() async throws {
        let attachment = try await sut.upload(cipherId: cipherId, fileName: "a.txt", data: Data("A".utf8),
                                              cipherKey: cipherKey)
        XCTAssertNotNil(api.lastUploadedBlob)
        let cached = try await vault.itemDetail(id: cipherId)
        XCTAssertEqual(cached.attachments.map(\.id), [attachment.id])
    }
}
