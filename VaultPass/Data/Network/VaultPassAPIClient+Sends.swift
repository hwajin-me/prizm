import Foundation
import os.log

// Send endpoints (Bitwarden Server SendsController).
// Split out of VaultPassAPIClient.swift; shared state and request plumbing stay there.
extension VaultPassAPIClientImpl {
    func listSends() async throws -> [RawSend] {
        let response: SendListResponse = try await perform(request: sendRequest(method: "GET"))
        return response.data
    }

    func createSend(_ send: RawSend) async throws -> RawSend {
        var request = try sendRequest(method: "POST")
        request.httpBody = try JSONEncoder().encode(send)
        return try await perform(request: request)
    }

    func deleteSend(id: String) async throws {
        try await performEmpty(request: sendRequest(method: "DELETE", id: id))
    }

    func fetchSend(id: String) async throws -> RawSend {
        try await perform(request: sendRequest(method: "GET", id: id))
    }

    func updateSend(id: String, _ send: RawSend) async throws -> RawSend {
        var request = try sendRequest(method: "PUT", id: id)
        request.httpBody = try JSONEncoder().encode(send)
        return try await perform(request: request)
    }

    func removeSendPassword(id: String) async throws -> RawSend {
        try await perform(request: sendRequest(method: "PUT", id: id, suffix: ["remove-password"]))
    }

    func createFileSend(_ send: RawSend) async throws -> SendFileUploadResponse {
        var request = try sendRequest(method: "POST", suffix: ["file", "v2"])
        request.httpBody = try JSONEncoder().encode(send)
        return try await perform(request: request)
    }

    func uploadSendFile(sendId: String, fileId: String, encryptedFileName: String,
                        encryptedBlob: Data, progress: (@Sendable (Double) -> Void)?) async throws {
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        let url = apiRoot(base).appendingPathComponent("sends").appendingPathComponent(sendId)
            .appendingPathComponent("file").appendingPathComponent(fileId)
        try await uploadMultipart(to: url, fileName: encryptedFileName, blob: encryptedBlob, progress: progress)
    }

    func sendFileDownloadURL(accessId: String, fileId: String, passwordHash: String?) async throws -> URL {
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        let url = apiRoot(base).appendingPathComponent("sends").appendingPathComponent(accessId)
            .appendingPathComponent("access").appendingPathComponent("file").appendingPathComponent(fileId)
        // Anonymous endpoint, as in the Bitwarden web client: no bearer token is sent.
        var request = baseRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        var body: [String: String] = [:]
        if let passwordHash { body["password"] = passwordHash }
        request.httpBody = try JSONEncoder().encode(body)
        let response: SendFileDownloadResponse = try await perform(request: request)
        guard let resolved = URL(string: response.url, relativeTo: base)?.absoluteURL,
              resolved.scheme?.lowercased() == "https" || resolved.host == base.host else {
            throw APIError.decodingFailed
        }
        return resolved
    }

    private func sendRequest(method: String, id: String? = nil, suffix: [String] = []) throws -> URLRequest {
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        var url = apiRoot(base).appendingPathComponent("sends")
        if let id { url.appendPathComponent(id) }
        for component in suffix { url.appendPathComponent(component) }
        var request = baseRequest(url: url)
        request.httpMethod = method
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        authorize(&request)
        return request
    }
}
