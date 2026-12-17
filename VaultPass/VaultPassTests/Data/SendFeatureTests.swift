import XCTest
@testable import VaultPass

/// Send edit, file Sends, unreadable counts and the Bitwarden file framing. Unrun when
/// written (no build allowed in the worker); network and crypto keys are mocks or fixed test keys.
@MainActor
final class SendFeatureTests: XCTestCase {
    private let personal = CryptoKeys(encryptionKey: Data(repeating: 1, count: 32), macKey: Data(repeating: 2, count: 32))
    private var api: MockVaultPassAPIClient!
    private var crypto: MockVaultPassCryptoService!
    private var useCase: TextSendUseCaseImpl!
    private var folder: URL!

    override func setUp() async throws {
        api = MockVaultPassAPIClient()
        await api.setBaseURL(URL(string: "https://vault.example")!)
        crypto = MockVaultPassCryptoService()
        crypto.stubbedVaultKeys = personal
        await crypto.unlockWith(keys: personal)
        folder = FileManager.default.temporaryDirectory.appendingPathComponent("vaultpass-send-\(UUID().uuidString)")
        useCase = TextSendUseCaseImpl(api: api, crypto: crypto, accessState: VaultAccessState(),
                                      scratch: TransferScratch(root: folder.appendingPathComponent("scratch")),
                                      webVaultURL: { URL(string: "https://vault.example")! })
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    }

    override func tearDown() async throws {
        try? FileManager.default.removeItem(at: folder)
    }

    private func file(named name: String, bytes: Int) throws -> URL {
        let url = folder.appendingPathComponent(name)
        try Data(repeating: 0x41, count: bytes).write(to: url)
        return url
    }

    private func seed(of send: RawSend) throws -> Data {
        try EncString(string: send.key).decrypt(keys: personal)
    }

    // MARK: - EncArrayBuffer

    func testFrameUsesBitwardenLayoutAndRoundTrips() throws {
        let iv = Data(repeating: 0x11, count: 16)
        let ciphertext = Data(repeating: 0x22, count: 32)
        let mac = Data(repeating: 0x33, count: 32)
        let framed = try EncArrayBuffer.frame(iv + ciphertext + mac)
        XCTAssertEqual(framed.first, 2)
        XCTAssertEqual(framed[1..<17], iv)
        XCTAssertEqual(framed[17..<49], mac)
        XCTAssertEqual(framed[49...], ciphertext)
        XCTAssertEqual(EncArrayBuffer.unframe(framed), iv + ciphertext + mac)
        XCTAssertNil(EncArrayBuffer.unframe(Data([0]) + iv + mac + ciphertext))
        XCTAssertThrowsError(try EncArrayBuffer.frame(Data(count: 48)))
    }

    func testFileEncryptionRoundTripWithRealCryptoAndRejectsTampering() throws {
        let real = VaultPassCryptoServiceImpl()
        let keys = try SendCrypto.deriveKey(Data(0..<16))
        let plaintext = Data("file contents".utf8)
        var encrypted = try SendCrypto.encryptFile(plaintext, keys: keys, crypto: real)
        XCTAssertEqual(encrypted.first, EncArrayBuffer.aesCbc256HmacSha256)
        XCTAssertEqual(try SendCrypto.decryptFile(encrypted, keys: keys, crypto: real), plaintext)
        encrypted[encrypted.endIndex - 1] ^= 0xFF
        XCTAssertThrowsError(try SendCrypto.decryptFile(encrypted, keys: keys, crypto: real))
    }

    func testSendDatesParseServerFormats() throws {
        XCTAssertNotNil(SendDates.date("2026-12-16T01:02:03Z"))
        XCTAssertNotNil(SendDates.date("2026-12-16T01:02:03.123Z"))
        // Seven .NET digits keep millisecond precision, the same on every macOS version.
        let whole = try XCTUnwrap(SendDates.date("2026-12-16T01:02:03Z"))
        let dotNet = try XCTUnwrap(SendDates.date("2026-12-16T01:02:03.1234567Z"))
        XCTAssertEqual(dotNet, SendDates.date("2026-12-16T01:02:03.123Z"))
        XCTAssertEqual(dotNet.timeIntervalSince(whole), 0.123, accuracy: 0.0005)
        XCTAssertNil(SendDates.date("not a date"))
    }

    // MARK: - List

    func testUnreadableSendsAreCountedNotDropped() async throws {
        _ = try await useCase.create(TextSendDraft(name: "Readable", text: "t"))
        api.sends.append(RawSend(id: "broken", accessId: "broken", name: "2.x|y|z", key: "2.bad|bad|bad",
                                 deletionDate: "2026-12-30T00:00:00Z"))
        let report = try await useCase.listReport()
        XCTAssertEqual(report.sends.map(\.name), ["Readable"])
        XCTAssertEqual(report.unreadableCount, 1)
        let plain = try await useCase.list()
        XCTAssertEqual(plain.count, 1)
    }

    // MARK: - Edit

    func testEditKeepsKeyNeverEchoesServerPasswordAndChangesFields() async throws {
        let created = try await useCase.create(TextSendDraft(name: "Old", text: "old text", password: "first"))
        let original = try XCTUnwrap(api.sends.first)
        let details = try await useCase.details(id: created.id)
        XCTAssertEqual(details.text, "old text")
        XCTAssertTrue(details.send.hasPassword)

        var draft = TextSendDraft(name: "New", text: "new text", maxAccessCount: 3)
        draft.hideText = true
        draft.disabled = true
        let updated = try await useCase.update(id: created.id, draft)
        let wire = try XCTUnwrap(api.lastUpdatedSend)
        XCTAssertEqual(wire.key, original.key, "Editing must not re-key the Send; old links keep working")
        XCTAssertNil(wire.password, "The server's password hash must never be sent back")
        XCTAssertEqual(wire.text?.hidden, true)
        XCTAssertEqual(wire.disabled, true)
        XCTAssertEqual(wire.maxAccessCount, 3)
        XCTAssertEqual(updated.name, "New")
        XCTAssertEqual(updated.link, created.link)
        XCTAssertTrue(api.removedPasswordSendIds.isEmpty)
        let sendKeys = try SendCrypto.deriveKey(seed(of: original))
        XCTAssertEqual(try EncString(string: XCTUnwrap(wire.text?.text)).decrypt(keys: sendKeys), Data("new text".utf8))
    }

    func testEditSetsAndRemovesPassword() async throws {
        let created = try await useCase.create(TextSendDraft(name: "N", text: "t", password: "first"))
        let seed = try seed(of: XCTUnwrap(api.sends.first))
        _ = try await useCase.update(id: created.id, TextSendDraft(name: "N", text: "t", password: "second"))
        XCTAssertEqual(api.lastUpdatedSend?.password, try SendCrypto.passwordHash("second", seed: seed))

        var remove = TextSendDraft(name: "N", text: "t")
        remove.removePassword = true
        let result = try await useCase.update(id: created.id, remove)
        XCTAssertEqual(api.removedPasswordSendIds, [created.id])
        XCTAssertFalse(result.hasPassword)
    }

    func testInvalidEditDoesNotReachServer() async throws {
        let created = try await useCase.create(TextSendDraft(name: "N", text: "t"))
        do {
            _ = try await useCase.update(id: created.id, TextSendDraft(name: "N", text: "t", maxAccessCount: 0))
            XCTFail("Invalid edit accepted")
        } catch { XCTAssertEqual(error as? SharingError, .invalidSendOptions) }
        XCTAssertNil(api.lastUpdatedSend)
    }

    // MARK: - File Sends

    func testCreateFileSendEncryptsNameAndFramesBlob() async throws {
        let url = try file(named: "report.pdf", bytes: 12)
        let created = try await useCase.createFile(TextSendDraft(name: "Report", text: ""), fileURL: url, progress: nil)
        let request = try XCTUnwrap(api.lastFileSendRequest)
        XCTAssertEqual(request.type, 1)
        XCTAssertNil(request.text)
        let blob = try XCTUnwrap(api.lastUploadedSendBlob)
        XCTAssertEqual(blob.first, 2)
        XCTAssertEqual(request.fileLength, blob.count)
        let sendKeys = try SendCrypto.deriveKey(seed(of: request))
        XCTAssertEqual(try EncString(string: XCTUnwrap(request.file?.fileName)).decrypt(keys: sendKeys),
                       Data("report.pdf".utf8))
        XCTAssertEqual(api.lastUploadedSendFileName, request.file?.fileName)
        // The streamed blob is the same format the in-memory primitive reads.
        XCTAssertEqual(try SendCrypto.decryptFile(blob, keys: sendKeys, crypto: VaultPassCryptoServiceImpl()),
                       Data(repeating: 0x41, count: 12))
        XCTAssertEqual(created.kind, .file)
        XCTAssertEqual(created.fileName, "report.pdf")
    }

    func testFailedFileUploadDeletesTheSend() async throws {
        api.uploadSendFileShouldThrow = APIError.httpError(statusCode: 500, body: "")
        let url = try file(named: "a.txt", bytes: 4)
        do {
            _ = try await useCase.createFile(TextSendDraft(name: "A", text: ""), fileURL: url, progress: nil)
            XCTFail("Failed upload reported success")
        } catch { XCTAssertEqual(error as? SendError, .uploadFailedRolledBack) }
        XCTAssertEqual(api.deletedSendIds, ["file-send-id"])
        XCTAssertTrue(api.sends.isEmpty)
    }

    func testOversizedAndEmptyFilesAreRefusedBeforeReading() async throws {
        let big = folder.appendingPathComponent("big.bin")
        FileManager.default.createFile(atPath: big.path, contents: nil)
        let handle = try FileHandle(forWritingTo: big)
        try handle.truncate(atOffset: UInt64(SendLimits.maximumFileBytes + 1)) // sparse, no disk use
        try handle.close()
        do {
            _ = try await useCase.createFile(TextSendDraft(name: "Big", text: ""), fileURL: big, progress: nil)
            XCTFail("Oversized file accepted")
        } catch { XCTAssertEqual(error as? SendError, .fileTooLarge(limitBytes: SendLimits.maximumFileBytes)) }
        let empty = try file(named: "empty.txt", bytes: 0)
        do {
            _ = try await useCase.createFile(TextSendDraft(name: "Empty", text: ""), fileURL: empty, progress: nil)
            XCTFail("Empty file accepted")
        } catch { XCTAssertEqual(error as? SendError, .emptyFile) }
        XCTAssertNil(api.lastFileSendRequest)
    }

    func testDownloadDecryptsAndRequiresPasswordWhenProtected() async throws {
        let url = try file(named: "notes.txt", bytes: 5)
        var draft = TextSendDraft(name: "Notes", text: "")
        draft.password = "pw"
        let created = try await useCase.createFile(draft, fileURL: url, progress: nil)
        api.downloadBlobResult = try XCTUnwrap(api.lastUploadedSendBlob)
        let consent = SendDownloadConsent(remainingAccesses: nil)
        do {
            _ = try await useCase.downloadFile(id: created.id, password: nil, consent: consent, progress: nil)
            XCTFail("Protected download without password accepted")
        } catch { XCTAssertEqual(error as? SendError, .passwordRequired) }
        let result = try await useCase.downloadFile(id: created.id, password: "pw", consent: consent, progress: nil)
        defer { try? FileManager.default.removeItem(at: result.file.url) }
        XCTAssertEqual(result.fileName, "notes.txt")
        XCTAssertEqual(result.file.byteCount, 5)
        XCTAssertEqual(try Data(contentsOf: result.file.url), Data(repeating: 0x41, count: 5))
        let seed = try seed(of: XCTUnwrap(api.sends.first))
        XCTAssertEqual(api.sendDownloadRequests.last?.passwordHash, try SendCrypto.passwordHash("pw", seed: seed))
        XCTAssertEqual(api.sendDownloadRequests.last?.fileId, "file-id")
    }

    func testTamperedDownloadReleasesNoPlaintext() async throws {
        let url = try file(named: "a.txt", bytes: 40)
        let created = try await useCase.createFile(TextSendDraft(name: "A", text: ""), fileURL: url, progress: nil)
        var blob = try XCTUnwrap(api.lastUploadedSendBlob)
        blob[blob.count - 1] ^= 0x01
        api.downloadBlobResult = blob
        do {
            _ = try await useCase.downloadFile(id: created.id, password: nil,
                                               consent: SendDownloadConsent(remainingAccesses: nil), progress: nil)
            XCTFail("Tampered file accepted")
        } catch {
            XCTAssertEqual(error as? AttachmentCryptoError, .macMismatch)
        }
        let scratch = folder.appendingPathComponent("scratch")
        let leftovers = (try? FileManager.default.contentsOfDirectory(atPath: scratch.path)) ?? []
        XCTAssertEqual(leftovers, [], "Scratch folders must be removed after a failed download")
    }

    func testLastAccessIsUsedOnlyWithConsentAndCountsAreRechecked() async throws {
        let url = try file(named: "a.txt", bytes: 8)
        let created = try await useCase.createFile(TextSendDraft(name: "A", text: "", maxAccessCount: 2),
                                                   fileURL: url, progress: nil)
        api.downloadBlobResult = try XCTUnwrap(api.lastUploadedSendBlob)
        api.sends[0].accessCount = 1   // Someone else opened it since the list was loaded.

        do {
            _ = try await useCase.downloadFile(id: created.id, password: nil,
                                               consent: SendDownloadConsent(remainingAccesses: 2), progress: nil)
            XCTFail("Last access used without consent for it")
        } catch { XCTAssertEqual(error as? SendError, .lastAccessNeedsConfirmation) }
        XCTAssertTrue(api.sendDownloadRequests.isEmpty, "Refused before the counting endpoint was called")

        let result = try await useCase.downloadFile(id: created.id, password: nil,
                                                    consent: SendDownloadConsent(remainingAccesses: 1), progress: nil)
        try? FileManager.default.removeItem(at: result.file.url)
        XCTAssertEqual(api.sends[0].accessCount, 2)

        do {
            _ = try await useCase.downloadFile(id: created.id, password: nil,
                                               consent: SendDownloadConsent(remainingAccesses: 1), progress: nil)
            XCTFail("Download past the limit")
        } catch { XCTAssertEqual(error as? SendError, .noAccessesLeft) }
        XCTAssertEqual(api.sendDownloadRequests.count, 1)
    }

    // MARK: - Access rules on edit

    private func makeRestricted(_ extra: [String: SendJSONValue], password: String? = nil) async throws -> TextSend {
        let created = try await useCase.create(TextSendDraft(name: "Restricted", text: "t"))
        api.sends[0].extraFields = extra
        api.sends[0].password = password
        return created
    }

    func testEditPreservesEmailRestrictionExactly() async throws {
        let created = try await makeRestricted(["emails": .string("a@example.com, b@example.com"),
                                                "authType": .int(0), "object": .string("send")])
        let all = try await useCase.list()
        let listed = try XCTUnwrap(all.first)
        XCTAssertEqual(listed.access, .emails(["a@example.com", "b@example.com"]))
        XCTAssertNil(listed.editBlockedReason)

        _ = try await useCase.update(id: created.id, TextSendDraft(name: "Renamed", text: "t2"))
        let wire = try XCTUnwrap(api.lastUpdatedSend)
        XCTAssertEqual(wire.extraFields["emails"], .string("a@example.com, b@example.com"))
        XCTAssertEqual(wire.extraFields["authType"], .int(0))
        XCTAssertNil(wire.extraFields["object"])
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(wire)) as? [String: Any])
        XCTAssertEqual(json["emails"] as? String, "a@example.com, b@example.com")
        XCTAssertEqual(json["authType"] as? Int, 0)
        XCTAssertNil(json["password"])
    }

    func testEmailRestrictedSendRefusesPasswordChanges() async throws {
        let created = try await makeRestricted(["emails": .string("a@example.com"), "authType": .int(0)])
        var draft = TextSendDraft(name: "R", text: "t")
        draft.password = "new"
        do {
            _ = try await useCase.update(id: created.id, draft)
            XCTFail("Password added to an email-restricted Send")
        } catch { XCTAssertEqual(error as? SendError, .accessLimitedToEmails) }
        XCTAssertNil(api.lastUpdatedSend)
    }

    func testUnknownAuthTypeBlocksEdit() async throws {
        let created = try await makeRestricted(["authType": .int(7)])
        let all = try await useCase.list()
        let listed = try XCTUnwrap(all.first)
        XCTAssertNotNil(listed.editBlockedReason)
        do {
            _ = try await useCase.update(id: created.id, TextSendDraft(name: "R", text: "t"))
            XCTFail("Edited a Send with an unknown access type")
        } catch {
            guard case SendError.editingUnsupported? = error as? SendError else { return XCTFail("\(error)") }
        }
        XCTAssertNil(api.lastUpdatedSend)
        // Deleting still works.
        try await useCase.delete(id: created.id)
        XCTAssertEqual(api.deletedSendIds, [created.id])
    }

    func testUnknownFieldOrUnreadableEmailsBlockEdit() async throws {
        let created = try await makeRestricted(["newAccessRule": .bool(true)])
        do {
            _ = try await useCase.update(id: created.id, TextSendDraft(name: "R", text: "t"))
            XCTFail("Edited a Send with an unknown field")
        } catch {
            guard case SendError.editingUnsupported? = error as? SendError else { return XCTFail("\(error)") }
        }
        api.sends[0].extraFields = ["emails": .object(["list": .string("a@example.com")])]
        do {
            _ = try await useCase.update(id: created.id, TextSendDraft(name: "R", text: "t"))
            XCTFail("Edited a Send with unreadable emails")
        } catch {
            guard case SendError.editingUnsupported? = error as? SendError else { return XCTFail("\(error)") }
        }
        XCTAssertNil(api.lastUpdatedSend)
    }

    func testPlainSendRequestIsUnchangedByAccessHandling() async throws {
        let created = try await useCase.create(TextSendDraft(name: "Plain", text: "t"))
        let all = try await useCase.list()
        let listed = try XCTUnwrap(all.first)
        XCTAssertEqual(listed.access, .anyone)
        XCTAssertNil(listed.editBlockedReason)
        _ = try await useCase.update(id: created.id, TextSendDraft(name: "Plain 2", text: "t"))
        let wire = try XCTUnwrap(api.lastUpdatedSend)
        XCTAssertTrue(wire.extraFields.isEmpty)
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(wire)) as? [String: Any])
        let modelled = Set(RawSend.CodingKeys.allCases.map(\.stringValue))
        XCTAssertTrue(Set(json.keys).isSubset(of: modelled), "No new keys in a plain Send's request")
        XCTAssertNil(json["emails"])
        XCTAssertNil(json["authType"])
    }

    func testNewPasswordOnOpenSendKeepsAuthTypeConsistent() async throws {
        let created = try await makeRestricted(["authType": .int(2)])
        var draft = TextSendDraft(name: "R", text: "t")
        draft.password = "secret"
        _ = try await useCase.update(id: created.id, draft)
        XCTAssertEqual(api.lastUpdatedSend?.extraFields["authType"], .int(1))
        XCTAssertNotNil(api.lastUpdatedSend?.password)
    }

    func testRawSendRoundTripsUnknownFieldsVerbatim() throws {
        let json = #"""
        {"id":"s","accessId":"a","type":0,"name":"n","key":"k","deletionDate":"2026-12-30T00:00:00Z",
         "emails":"x@example.com","authType":0,"object":"send","future":{"list":[1,2.5,null,true,"s"]}}
        """#
        let raw = try JSONDecoder().decode(RawSend.self, from: Data(json.utf8))
        XCTAssertEqual(raw.extraFields["emails"], .string("x@example.com"))
        XCTAssertEqual(raw.extraFields["authType"], .int(0))
        XCTAssertEqual(raw.extraFields["future"], .object(["list": .array([.int(1), .double(2.5), .null, .bool(true), .string("s")])]))
        let again = try JSONDecoder().decode(RawSend.self, from: JSONEncoder().encode(raw))
        XCTAssertEqual(again.extraFields, raw.extraFields)
        XCTAssertEqual(again.name, "n")
    }

    // MARK: - Draft rules

    func testDraftValidationMessages() {
        let now = Date()
        XCTAssertNil(TextSendDraft(name: "n", text: "t").validationMessage(now: now))
        XCTAssertNotNil(TextSendDraft(name: " ", text: "t").validationMessage(now: now))
        XCTAssertNotNil(TextSendDraft(name: "n", text: "t", deletionDate: now.addingTimeInterval(32 * 86400)).validationMessage(now: now))
        XCTAssertNotNil(TextSendDraft(name: "n", text: "t", expirationDate: now.addingTimeInterval(8 * 86400)).validationMessage(now: now))
        XCTAssertNotNil(TextSendDraft(name: "n", text: "t", maxAccessCount: 0).validationMessage(now: now))
    }
}
