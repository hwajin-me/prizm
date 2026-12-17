import Foundation
import os.log

// Organization collection create, rename and delete.
// Split out of VaultPassAPIClient.swift; shared state and request plumbing stay there.
extension VaultPassAPIClientImpl {
    // MARK: - Collection CRUD

    /// Bitwarden collection body for create/rename — `groups` and `users` default to empty.
    private struct CollectionBody: Encodable {
        let name: String
        let groups: [String]
        let users: [String]
    }

    func createCollection(organizationId: String, encryptedName: String) async throws -> RawCollection {
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        try requireTrustedOrganization(organizationId)
        let url = apiRoot(base).appendingPathComponent("organizations/\(organizationId)/collections")
        var request = baseRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        authorize(&request)
        request.httpBody = try JSONEncoder().encode(CollectionBody(name: encryptedName, groups: [], users: []))
        return try await perform(request: request)
    }

    func renameCollection(id: String, organizationId: String, encryptedName: String) async throws -> RawCollection {
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        try requireTrustedOrganization(organizationId)
        let url = apiRoot(base).appendingPathComponent("organizations/\(organizationId)/collections/\(id)")
        var request = baseRequest(url: url)
        request.httpMethod = "PUT"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        authorize(&request)
        request.httpBody = try JSONEncoder().encode(CollectionBody(name: encryptedName, groups: [], users: []))
        return try await perform(request: request)
    }

    func deleteCollection(id: String, organizationId: String) async throws {
        try requireTrustedOrganization(organizationId)
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        let url = apiRoot(base).appendingPathComponent("organizations/\(organizationId)/collections/\(id)")
        var request = baseRequest(url: url)
        request.httpMethod = "DELETE"
        authorize(&request)
        try await performEmpty(request: request)
    }
}
