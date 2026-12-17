import XCTest
@testable import VaultPass

/// Request contracts of the Send edit, file Send and transfer endpoints (Bitwarden server
/// `SendsController`). Unrun when written (no build allowed in the worker).
@MainActor
final class VaultPassAPIClientSendTests: XCTestCase {
    private let sendJSON = #"{"id":"send","accessId":"access","type":1,"name":"n","key":"k","file":{"id":"file","fileName":"fn","size":12,"sizeName":"12 B"},"deletionDate":"2026-12-23T00:00:00Z","password":"server-hash"}"#

    override func tearDown() async throws {
        StubURLProtocol.reset()
        try await super.tearDown()
    }

    private func makeClient() async -> VaultPassAPIClientImpl {
        let json = sendJSON
        StubURLProtocol.requestHandler = { _, _ in (200, Data(json.utf8)) }
        let client = VaultPassAPIClientImpl(session: StubURLProtocol.makeSession())
        await client.setBaseURL(URL(string: "https://vault.example.com")!)
        await client.setAccessToken("token")
        return client
    }

    private func body() throws -> [String: Any] {
        try XCTUnwrap(JSONSerialization.jsonObject(with: XCTUnwrap(StubURLProtocol.lastBody)) as? [String: Any])
    }

    func testFileSizeDecodesFromNumberOrString() throws {
        let send = try JSONDecoder().decode(RawSend.self, from: Data(sendJSON.utf8))
        XCTAssertEqual(send.file?.size, "12")
        XCTAssertEqual(send.password, "server-hash")
    }

    func testEditEndpoints() async throws {
        let client = await makeClient()
        var send = try await client.fetchSend(id: "send")
        XCTAssertEqual(StubURLProtocol.lastRequest?.httpMethod, "GET")
        XCTAssertEqual(StubURLProtocol.lastRequest?.url?.path, "/api/sends/send")

        send.password = nil
        _ = try await client.updateSend(id: "send", send)
        XCTAssertEqual(StubURLProtocol.lastRequest?.httpMethod, "PUT")
        XCTAssertEqual(StubURLProtocol.lastRequest?.url?.path, "/api/sends/send")
        XCTAssertNil(try body()["password"], "No password key means: keep the current password")

        _ = try await client.removeSendPassword(id: "send")
        XCTAssertEqual(StubURLProtocol.lastRequest?.httpMethod, "PUT")
        XCTAssertEqual(StubURLProtocol.lastRequest?.url?.path, "/api/sends/send/remove-password")
    }

    func testFileSendEndpoints() async throws {
        let client = await makeClient()
        let uploadJSON = #"{"url":"https://blob.example/up","fileUploadType":0,"sendResponse":"# + sendJSON + "}"
        StubURLProtocol.requestHandler = { _, _ in (200, Data(uploadJSON.utf8)) }
        var request = try JSONDecoder().decode(RawSend.self, from: Data(sendJSON.utf8))
        request.id = nil
        request.password = nil
        request.fileLength = 99
        let response = try await client.createFileSend(request)
        XCTAssertEqual(StubURLProtocol.lastRequest?.url?.path, "/api/sends/file/v2")
        XCTAssertEqual(try body()["fileLength"] as? Int, 99)
        XCTAssertEqual(response.sendResponse?.file?.id, "file")

        StubURLProtocol.requestHandler = { _, _ in (200, Data()) }
        try await client.uploadSendFile(sendId: "send", fileId: "file", encryptedFileName: "2.a|b|c",
                                        encryptedBlob: Data([2, 1, 2, 3]), progress: nil)
        XCTAssertEqual(StubURLProtocol.lastRequest?.httpMethod, "POST")
        XCTAssertEqual(StubURLProtocol.lastRequest?.url?.path, "/api/sends/send/file/file")
        let multipart = try XCTUnwrap(StubURLProtocol.lastBody)
        XCTAssertNotNil(multipart.range(of: Data(#"name="data"; filename="2.a|b|c""#.utf8)))

        StubURLProtocol.requestHandler = { _, _ in (200, Data(#"{"id":"file","url":"https://blob.example/down"}"#.utf8)) }
        let url = try await client.sendFileDownloadURL(accessId: "access", fileId: "file", passwordHash: "hash")
        XCTAssertEqual(url.absoluteString, "https://blob.example/down")
        XCTAssertEqual(StubURLProtocol.lastRequest?.url?.path, "/api/sends/access/access/file/file")
        XCTAssertNil(StubURLProtocol.lastRequest?.value(forHTTPHeaderField: "Authorization"),
                     "The access endpoint is anonymous, like the web client")
        XCTAssertEqual(try body()["password"] as? String, "hash")
    }

    func testUploadReportsProgressAndCompletes() async throws {
        let client = await makeClient()
        StubURLProtocol.requestHandler = { _, _ in (200, Data()) }
        let reported = MockLockedValue<[Double]>([])
        try await client.uploadAttachmentAzure(signedURL: URL(string: "https://blob.example/up")!,
                                               encryptedBlob: Data(count: 64),
                                               progress: { value in reported.value.append(value) })
        XCTAssertEqual(StubURLProtocol.lastRequest?.httpMethod, "PUT")
        XCTAssertEqual(StubURLProtocol.lastRequest?.value(forHTTPHeaderField: "x-ms-blob-type"), "BlockBlob")
        XCTAssertNil(StubURLProtocol.lastRequest?.value(forHTTPHeaderField: "Authorization"))
        XCTAssertEqual(reported.value.last, 1)
    }

    // MARK: - File-based transfers

    func testFileBasedUploadsStreamTheSameBodiesAndCleanUp() async throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("vaultpass-api-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let scratch = TransferScratch(root: folder.appendingPathComponent("scratch"))
        StubURLProtocol.requestHandler = { _, _ in (200, Data()) }
        let client = VaultPassAPIClientImpl(session: StubURLProtocol.makeSession(), scratch: scratch)
        await client.setBaseURL(URL(string: "https://vault.example.com")!)
        await client.setAccessToken("token")
        let blob = Data([2] + (0..<200).map { UInt8($0) })
        let blobURL = folder.appendingPathComponent("blob")
        try blob.write(to: blobURL)

        try await client.uploadSendFile(sendId: "send", fileId: "file", encryptedFileName: "2.a|b|c",
                                        encryptedFileURL: blobURL, progress: nil)
        XCTAssertEqual(StubURLProtocol.lastRequest?.url?.path, "/api/sends/send/file/file")
        let multipart = try XCTUnwrap(StubURLProtocol.lastBody)
        XCTAssertNotNil(multipart.range(of: Data(#"name="data"; filename="2.a|b|c""#.utf8)))
        XCTAssertNotNil(multipart.range(of: blob), "The file is copied into the body unchanged")
        XCTAssertTrue(multipart.starts(with: Data("--".utf8)))
        XCTAssertEqual((try? FileManager.default.contentsOfDirectory(atPath: scratch.root.path)) ?? [], [],
                       "The multipart body file is removed after the upload")

        try await client.uploadAttachmentBitwardenHosted(cipherId: "c", attachmentId: "a",
                                                         encryptedFileURL: blobURL, progress: nil)
        XCTAssertEqual(StubURLProtocol.lastRequest?.url?.path, "/api/ciphers/c/attachment/a")
        XCTAssertEqual(StubURLProtocol.lastRequest?.value(forHTTPHeaderField: "Authorization"), "Bearer token")

        try await client.uploadAttachmentAzure(signedURL: URL(string: "https://blob.example/up")!,
                                               encryptedFileURL: blobURL, progress: nil)
        XCTAssertEqual(StubURLProtocol.lastRequest?.httpMethod, "PUT")
        XCTAssertEqual(StubURLProtocol.lastBody, blob)
        XCTAssertNil(StubURLProtocol.lastRequest?.value(forHTTPHeaderField: "Authorization"))
    }

    func testDownloadToFileWritesPrivateFileAndRefusesErrors() async throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("vaultpass-api-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let client = VaultPassAPIClientImpl(session: StubURLProtocol.makeSession(),
                                        scratch: TransferScratch(root: folder.appendingPathComponent("scratch")))
        let payload = Data((0..<300).map { UInt8($0 & 0xFF) })
        StubURLProtocol.requestHandler = { _, _ in (200, payload) }
        let destination = folder.appendingPathComponent("down")
        try await client.downloadBlob(from: URL(string: "https://blob.example/down")!, to: destination, progress: nil)
        XCTAssertEqual(try Data(contentsOf: destination), payload)
        let permissions = try FileManager.default.attributesOfItem(atPath: destination.path)[.posixPermissions] as? NSNumber
        XCTAssertEqual(permissions?.intValue, 0o600)

        StubURLProtocol.requestHandler = { _, _ in (403, Data()) }
        let refused = folder.appendingPathComponent("refused")
        do {
            try await client.downloadBlob(from: URL(string: "https://blob.example/down")!, to: refused, progress: nil)
            XCTFail("403 accepted")
        } catch {
            guard case APIError.httpError(403, _)? = error as? APIError else { return XCTFail("\(error)") }
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: refused.path))
    }
}
