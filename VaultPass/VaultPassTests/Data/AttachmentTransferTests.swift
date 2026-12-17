import XCTest
@testable import VaultPass

/// Attachment framing, rollback and size limits in `AttachmentRepositoryImpl`, with real
/// crypto and a mocked network. Unrun when written (no build allowed in the worker).
@MainActor
final class AttachmentTransferTests: XCTestCase {
    private var api: MockVaultPassAPIClient!
    private var vault: MockVaultRepository!
    private var sut: AttachmentRepositoryImpl!
    private let cipherId = "cipher-1"
    private let cipherKey = Data(repeating: 0xAB, count: 32) + Data(repeating: 0xCD, count: 32)
    private var folder: URL!

    override func setUp() async throws {
        api = MockVaultPassAPIClient()
        vault = MockVaultRepository()
        folder = FileManager.default.temporaryDirectory.appendingPathComponent("vaultpass-att-\(UUID().uuidString)")
        sut = AttachmentRepositoryImpl(apiClient: api, crypto: VaultPassCryptoServiceImpl(), vaultRepository: vault,
                                       scratch: TransferScratch(root: folder.appendingPathComponent("scratch")))
        let item = VaultItem(id: cipherId, name: "Item", isFavorite: false, isDeleted: false,
                             creationDate: Date(), revisionDate: Date(),
                             content: .secureNote(SecureNoteContent(notes: nil, customFields: [])), attachments: [])
        await vault.populate(items: [item], folders: [], organizations: [], collections: [], syncedAt: Date())
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    }

    override func tearDown() async throws {
        try? FileManager.default.removeItem(at: folder)
    }

    func testUploadUsesBitwardenFramingAndDownloadsItBack() async throws {
        let plain = Data("interop".utf8)
        let attachment = try await sut.upload(cipherId: cipherId, fileName: "a.txt", data: plain, cipherKey: cipherKey)
        let blob = try XCTUnwrap(api.lastUploadedBlob)
        XCTAssertEqual(blob.first, 2, "type ‖ IV ‖ MAC ‖ ciphertext, as Bitwarden clients expect")
        XCTAssertEqual(api.lastAttachmentMetadataRequest?.fileSize, blob.count)
        api.downloadBlobResult = blob
        let stored = Attachment(id: attachment.id, fileName: "a.txt", encryptedKey: attachment.encryptedKey,
                                size: plain.count, sizeName: "7 B", url: "https://blob.example/a", isUploadIncomplete: false)
        let downloaded = try await sut.download(cipherId: cipherId, attachment: stored, cipherKey: cipherKey)
        XCTAssertEqual(downloaded, plain)
    }

    func testUploadFromFileReportsProgress() async throws {
        let url = folder.appendingPathComponent("b.txt")
        try Data("from disk".utf8).write(to: url)
        let reported = MockLockedValue<[Double]>([])
        _ = try await sut.upload(cipherId: cipherId, fileName: "b.txt", fileURL: url, cipherKey: cipherKey,
                                 progress: { value in reported.value.append(value) })
        XCTAssertEqual(api.uploadBitwardenHostedCallCount, 1)
        XCTAssertEqual(reported.value.last, 1)
        let attachments = try await vault.itemDetail(id: cipherId).attachments
        XCTAssertEqual(attachments.map(\.fileName), ["b.txt"])
    }

    func testFailedBlobUploadRemovesRegisteredAttachment() async throws {
        api.uploadBitwardenHostedShouldThrow = APIError.httpError(statusCode: 500, body: "")
        do {
            _ = try await sut.upload(cipherId: cipherId, fileName: "c.txt", data: Data("x".utf8), cipherKey: cipherKey)
            XCTFail("Failed upload reported success")
        } catch {
            XCTAssertEqual(error as? AttachmentTransferError, .uploadFailedRolledBack)
        }
        XCTAssertEqual(api.lastDeletedAttachmentId, "att-123")
        let attachments = try await vault.itemDetail(id: cipherId).attachments
        XCTAssertTrue(attachments.isEmpty, "No orphan attachment may remain in the item")
        XCTAssertGreaterThan(vault.updateAttachmentsCallCount, 0, "The revision is refreshed after rollback")
    }

    func testCancelledBlobUploadStillRollsBack() async throws {
        api.uploadBitwardenHostedShouldThrow = URLError(.cancelled)
        do {
            _ = try await sut.upload(cipherId: cipherId, fileName: "d.txt", data: Data("x".utf8), cipherKey: cipherKey)
            XCTFail("Cancelled upload reported success")
        } catch {
            XCTAssertTrue(error is CancellationError)
        }
        XCTAssertEqual(api.deleteAttachmentCallCount, 1)
    }

    func testOversizedFileIsRefusedBeforeReadingOrRegistering() async throws {
        let big = folder.appendingPathComponent("big.bin")
        FileManager.default.createFile(atPath: big.path, contents: nil)
        let handle = try FileHandle(forWritingTo: big)
        try handle.truncate(atOffset: UInt64(AttachmentLimits.maximumBytes + 1)) // sparse
        try handle.close()
        do {
            _ = try await sut.upload(cipherId: cipherId, fileName: "big.bin", fileURL: big, cipherKey: cipherKey, progress: nil)
            XCTFail("Oversized file accepted")
        } catch {
            XCTAssertEqual(error as? AttachmentTransferError, .tooLarge(bytes: AttachmentLimits.maximumBytes + 1))
        }
        XCTAssertEqual(api.createAttachmentMetadataCallCount, 0)
    }

    // MARK: - Read-only collections

    private func assertReadOnly(_ error: Error, file: StaticString = #filePath, line: UInt = #line) {
        guard case VaultError.readOnlyItem? = error as? VaultError else {
            return XCTFail("expected VaultError.readOnlyItem, got \(error)", file: file, line: line)
        }
    }

    /// Populates an organization item whose only collection is read-only.
    private func makeReadOnlyItem(attachments: [Attachment] = []) async {
        let item = VaultItem(id: cipherId, name: "Item", isFavorite: false, isDeleted: false,
                             creationDate: Date(), revisionDate: Date(),
                             content: .secureNote(SecureNoteContent(notes: nil, customFields: [])),
                             attachments: attachments, organizationId: "org", collectionIds: ["ro"])
        let collection = OrgCollection(id: "ro", organizationId: "org", name: "R", readOnly: true, hidePasswords: false)
        await vault.populate(items: [item], folders: [], organizations: [], collections: [collection], syncedAt: Date())
    }

    func testUploadToReadOnlyItemIsRefusedBeforeAnyNetworkCall() async throws {
        await makeReadOnlyItem()
        do {
            _ = try await sut.upload(cipherId: cipherId, fileName: "a.txt", data: Data("x".utf8), cipherKey: cipherKey)
            XCTFail("expected readOnlyItem")
        } catch {
            assertReadOnly(error)
        }
        let url = folder.appendingPathComponent("ro.txt")
        try Data("y".utf8).write(to: url)
        do {
            _ = try await sut.upload(cipherId: cipherId, fileName: "ro.txt", fileURL: url, cipherKey: cipherKey, progress: nil)
            XCTFail("expected readOnlyItem")
        } catch {
            assertReadOnly(error)
        }
        XCTAssertEqual(api.createAttachmentMetadataCallCount, 0)
        XCTAssertEqual(api.uploadBitwardenHostedCallCount, 0)
    }

    func testDeleteOnReadOnlyItemIsRefusedBeforeAnyNetworkCall() async throws {
        let existing = Attachment(id: "att", fileName: "a", encryptedKey: "k", size: 1, sizeName: "1 B",
                                  url: nil, isUploadIncomplete: false)
        await makeReadOnlyItem(attachments: [existing])
        do {
            try await sut.delete(cipherId: cipherId, attachmentId: "att")
            XCTFail("expected readOnlyItem")
        } catch {
            assertReadOnly(error)
        }
        XCTAssertEqual(api.deleteAttachmentCallCount, 0)
    }

    func testWriteToItemMissingFromCacheIsRefused() async throws {
        await vault.populate(items: [], folders: [], organizations: [], collections: [], syncedAt: Date())
        do {
            _ = try await sut.upload(cipherId: cipherId, fileName: "a.txt", data: Data("x".utf8), cipherKey: cipherKey)
            XCTFail("expected an error")
        } catch {
            XCTAssertEqual(api.createAttachmentMetadataCallCount, 0)
        }
    }

    func testEditableOrganizationItemStillUploads() async throws {
        let item = VaultItem(id: cipherId, name: "Item", isFavorite: false, isDeleted: false,
                             creationDate: Date(), revisionDate: Date(),
                             content: .secureNote(SecureNoteContent(notes: nil, customFields: [])),
                             organizationId: "org", collectionIds: ["rw"])
        let collection = OrgCollection(id: "rw", organizationId: "org", name: "W", readOnly: false, hidePasswords: false)
        await vault.populate(items: [item], folders: [], organizations: [], collections: [collection], syncedAt: Date())
        _ = try await sut.upload(cipherId: cipherId, fileName: "a.txt", data: Data("x".utf8), cipherKey: cipherKey)
        XCTAssertEqual(api.createAttachmentMetadataCallCount, 1)
    }
}
