import Foundation
import os.log

// Folder create, rename and delete.
// Split out of VaultPassAPIClient.swift; shared state and request plumbing stay there.
extension VaultPassAPIClientImpl {
    // MARK: - Folder CRUD

    func createFolder(encryptedName: String) async throws -> RawFolder {
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        let url = apiRoot(base).appendingPathComponent("folders")
        var request = baseRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        authorize(&request)
        request.httpBody = try JSONEncoder().encode(["name": encryptedName])
        return try await perform(request: request)
    }

    func updateFolder(id: String, encryptedName: String) async throws -> RawFolder {
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        let url = apiRoot(base).appendingPathComponent("folders/\(id)")
        var request = baseRequest(url: url)
        request.httpMethod = "PUT"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        authorize(&request)
        request.httpBody = try JSONEncoder().encode(["name": encryptedName])
        return try await perform(request: request)
    }

    func deleteFolder(id: String) async throws {
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        let url = apiRoot(base).appendingPathComponent("folders/\(id)")
        var request = baseRequest(url: url)
        request.httpMethod = "DELETE"
        authorize(&request)
        try await performEmpty(request: request)
    }
}
