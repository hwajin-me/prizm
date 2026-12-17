import Foundation
import os.log

// Attachment metadata, uploads and downloads, and the file-based transfers shared with file Sends.
// Split out of VaultPassAPIClient.swift; shared state and request plumbing stay there.
extension VaultPassAPIClientImpl {
    // MARK: - createAttachmentMetadata

    func createAttachmentMetadata(cipherId: String, body: AttachmentMetadataRequest) async throws -> AttachmentMetadataResponse {
        try requireTrustedCipher(cipherId)
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        let url = apiRoot(base).appendingPathComponent("ciphers").appendingPathComponent(cipherId).appendingPathComponent("attachment/v2")
        var request = baseRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        authorize(&request)
        request.httpBody = try JSONEncoder().encode(body)
        let response: AttachmentMetadataResponse = try await perform(request: request)
        uploadOwners[response.url] = cipherId
        return response
    }

    // MARK: - uploadAttachmentBitwardenHosted

    func uploadAttachmentBitwardenHosted(cipherId: String, attachmentId: String, encryptedBlob: Data,
                                         progress: (@Sendable (Double) -> Void)?) async throws {
        try requireTrustedCipher(cipherId)
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        let url = apiRoot(base).appendingPathComponent("ciphers").appendingPathComponent(cipherId).appendingPathComponent("attachment").appendingPathComponent(attachmentId)
        try await uploadMultipart(to: url, fileName: "attachment", blob: encryptedBlob, progress: progress)
    }

    // MARK: - uploadAttachmentAzure

    func uploadAttachmentAzure(signedURL: URL, encryptedBlob: Data,
                               progress: (@Sendable (Double) -> Void)?) async throws {
        try requireTrustedUpload(signedURL)
        // Azure Blob Storage requires `x-ms-blob-type: BlockBlob` on PUT uploads.
        // Reference: https://learn.microsoft.com/en-us/rest/api/storageservices/put-blob
        // The signed URL carries its own SAS token; never attach the Bitwarden bearer token.
        var request = URLRequest(url: signedURL)
        request.httpMethod = "PUT"
        request.setValue("BlockBlob", forHTTPHeaderField: "x-ms-blob-type")
        request.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type")
        do {
            try await performUpload(request, body: encryptedBlob, progress: progress)
        } catch APIError.httpError(let code, _) {
            throw APIError.httpError(statusCode: code, body: "Azure upload failed")
        }
    }

    // MARK: - fetchAttachmentDownloadURL

    func fetchAttachmentDownloadURL(cipherId: String, attachmentId: String) async throws -> AttachmentDownloadResponse {
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        let url = apiRoot(base).appendingPathComponent("ciphers").appendingPathComponent(cipherId).appendingPathComponent("attachment").appendingPathComponent(attachmentId)
        var request = baseRequest(url: url)
        request.httpMethod = "GET"
        authorize(&request)
        return try await perform(request: request)
    }

    // MARK: - deleteAttachment

    func deleteAttachment(cipherId: String, attachmentId: String) async throws {
        try requireTrustedCipher(cipherId)
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        let url = apiRoot(base).appendingPathComponent("ciphers").appendingPathComponent(cipherId).appendingPathComponent("attachment").appendingPathComponent(attachmentId)
        var request = baseRequest(url: url)
        request.httpMethod = "DELETE"
        authorize(&request)
        try await performEmpty(request: request)
    }


    // MARK: - downloadBlob

    func downloadBlob(from url: URL, progress: (@Sendable (Double) -> Void)?) async throws -> Data {
        guard url.scheme?.lowercased() == "https" else { throw APIError.insecureConnection }
        let transfer = BoundedTransfer(limit: ResponseLimit.download, redirects: .httpsOnly, progress: progress)
        let (data, response) = try await transfer.run(URLRequest(url: url), session: session)
        guard let http = response as? HTTPURLResponse else {
            throw APIError.httpError(statusCode: 0, body: "Invalid response")
        }
        guard (200..<300).contains(http.statusCode) else {
            throw APIError.httpError(statusCode: http.statusCode, body: "")
        }
        progress?(1)
        return data
    }

    // MARK: - Transfer helpers

    /// Multipart/form-data with a single `data` field, as the Bitwarden server's direct
    /// upload endpoints (`attachment/{id}`, `sends/{id}/file/{fileId}`) read it.
    func uploadMultipart(to url: URL, fileName: String, blob: Data,  // Internal, not private: VaultPassAPIClient+Sends.swift uses it.
                                 progress: (@Sendable (Double) -> Void)?) async throws {
        // The file name is an EncString or a constant; strip anything that could break the header.
        let safeName = String(fileName.filter { $0 != "\"" && $0 != "\r" && $0 != "\n" })
        let boundary = UUID().uuidString
        var body = Data()
        body.append(Data("--\(boundary)\r\n".utf8))
        body.append(Data("Content-Disposition: form-data; name=\"data\"; filename=\"\(safeName)\"\r\n".utf8))
        body.append(Data("Content-Type: application/octet-stream\r\n\r\n".utf8))
        body.append(blob)
        body.append(Data("\r\n--\(boundary)--\r\n".utf8))
        defer { body.wipe() }

        var request = baseRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("multipart/form-data; boundary=\(boundary)", forHTTPHeaderField: "Content-Type")
        authorize(&request)
        try await performUpload(request, body: body, progress: progress)
    }

    /// `upload(for:from:)` rather than `httpBody` so URLSession reports sent bytes to the
    /// task delegate. Cancelling the calling Swift task cancels the URLSession task.
    private func performUpload(_ request: URLRequest, body: Data,
                               progress: (@Sendable (Double) -> Void)?) async throws {
        let (data, response) = try await send(request, .uploadData(body, progress: progress))
        guard let http = response as? HTTPURLResponse else {
            throw APIError.httpError(statusCode: 0, body: "")
        }
        logger.debug("[\(http.statusCode)] \(request.httpMethod ?? "?") upload")
        guard (200..<300).contains(http.statusCode) else {
            logger.error("HTTP \(http.statusCode) for upload")
            throw APIError.httpError(statusCode: http.statusCode, body: Self.errorText(data))
        }
        progress?(1)
    }

    // MARK: - File-based transfers

    func uploadAttachmentBitwardenHosted(cipherId: String, attachmentId: String, encryptedFileURL: URL,
                                         progress: (@Sendable (Double) -> Void)?) async throws {
        try requireTrustedCipher(cipherId)
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        let url = apiRoot(base).appendingPathComponent("ciphers").appendingPathComponent(cipherId)
            .appendingPathComponent("attachment").appendingPathComponent(attachmentId)
        try await uploadMultipart(to: url, fileName: "attachment", fileURL: encryptedFileURL, progress: progress)
    }

    func uploadAttachmentAzure(signedURL: URL, encryptedFileURL: URL,
                               progress: (@Sendable (Double) -> Void)?) async throws {
        try requireTrustedUpload(signedURL)
        // Same request as the in-memory variant: BlockBlob PUT, SAS in the URL, no bearer token.
        var request = URLRequest(url: signedURL)
        request.httpMethod = "PUT"
        request.setValue("BlockBlob", forHTTPHeaderField: "x-ms-blob-type")
        request.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type")
        do {
            try await performUpload(request, fromFile: encryptedFileURL, progress: progress)
        } catch APIError.httpError(let code, _) {
            throw APIError.httpError(statusCode: code, body: "Azure upload failed")
        }
    }

    func uploadSendFile(sendId: String, fileId: String, encryptedFileName: String,
                        encryptedFileURL: URL, progress: (@Sendable (Double) -> Void)?) async throws {
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        let url = apiRoot(base).appendingPathComponent("sends").appendingPathComponent(sendId)
            .appendingPathComponent("file").appendingPathComponent(fileId)
        try await uploadMultipart(to: url, fileName: encryptedFileName, fileURL: encryptedFileURL, progress: progress)
    }

    /// `URLSession.download` writes to its own temporary file, which the async API does not
    /// delete; it is moved to `destination` or removed here on every path.
    func downloadBlob(from url: URL, to destination: URL,
                      progress: (@Sendable (Double) -> Void)?) async throws {
        try await downloadBlob(from: url, to: destination, expectedBytes: nil, progress: progress)
    }

    /// Streams the body straight into `destination` (created exclusively, 0600) and stops
    /// past the limit; a partial or failed file is removed.
    func downloadBlob(from url: URL, to destination: URL, expectedBytes: Int?,
                      progress: (@Sendable (Double) -> Void)?) async throws {
        guard url.scheme?.lowercased() == "https" else { throw APIError.insecureConnection }
        guard FileManager.default.createFile(atPath: destination.path, contents: nil,
                                             attributes: [.posixPermissions: 0o600]) else {
            throw CocoaError(.fileWriteUnknown)
        }
        do {
            let handle = try FileHandle(forWritingTo: destination)
            defer {
                do { try handle.close() }
                catch { logger.error("download: closing the blob file failed") }
            }
            let transfer = BoundedTransfer(limit: ResponseLimit.download(expected: expectedBytes),
                                           redirects: .httpsOnly, sink: handle, progress: progress)
            let (_, response) = try await transfer.run(URLRequest(url: url), session: session)
            guard let http = response as? HTTPURLResponse else {
                throw APIError.httpError(statusCode: 0, body: "Invalid response")
            }
            guard (200..<300).contains(http.statusCode) else {
                throw APIError.httpError(statusCode: http.statusCode, body: "")
            }
        } catch {
            do { try FileManager.default.removeItem(at: destination) }
            catch { logger.error("download: partial blob could not be removed") }
            throw error
        }
        progress?(1)
    }

    /// Writes the multipart body (prefix, the encrypted file in 1 MiB chunks, suffix) to a
    /// scratch file and uploads it with `upload(for:fromFile:)`, so the body is never held in
    /// memory. The body contains ciphertext only and is removed afterwards.
    private func uploadMultipart(to url: URL, fileName: String, fileURL: URL,
                                 progress: (@Sendable (Double) -> Void)?) async throws {
        let safeName = String(fileName.filter { $0 != "\"" && $0 != "\r" && $0 != "\n" })
        let boundary = UUID().uuidString
        let folder = try scratch.makeFolder()
        defer {
            do { try FileManager.default.removeItem(at: folder) }
            catch { logger.error("upload: multipart body could not be removed") }
        }
        let body = folder.appendingPathComponent("multipart")
        try await MultipartBodyWriter.write(
            prefix: Data(("--\(boundary)\r\n" +
                          "Content-Disposition: form-data; name=\"data\"; filename=\"\(safeName)\"\r\n" +
                          "Content-Type: application/octet-stream\r\n\r\n").utf8),
            fileURL: fileURL,
            suffix: Data("\r\n--\(boundary)--\r\n".utf8),
            to: body)

        var request = baseRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("multipart/form-data; boundary=\(boundary)", forHTTPHeaderField: "Content-Type")
        authorize(&request)
        try await performUpload(request, fromFile: body, progress: progress)
    }

    private func performUpload(_ request: URLRequest, fromFile fileURL: URL,
                               progress: (@Sendable (Double) -> Void)?) async throws {
        let (data, response) = try await send(request, .uploadFile(fileURL, progress: progress))
        guard let http = response as? HTTPURLResponse else {
            throw APIError.httpError(statusCode: 0, body: "")
        }
        logger.debug("[\(http.statusCode)] \(request.httpMethod ?? "?") upload")
        guard (200..<300).contains(http.statusCode) else {
            logger.error("HTTP \(http.statusCode) for upload")
            throw APIError.httpError(statusCode: http.statusCode, body: Self.errorText(data))
        }
        progress?(1)
    }
}
