import Foundation
import os.log

// The full vault sync (`GET /api/sync`).
// Split out of VaultPassAPIClient.swift; shared state and request plumbing stay there.
extension VaultPassAPIClientImpl {
    // MARK: - fetchSync

    func fetchSync() async throws -> SyncResponse {
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        var components   = URLComponents(url: apiRoot(base).appendingPathComponent("sync"), resolvingAgainstBaseURL: false)!
        // Domains are included: base-domain matching needs the account's equivalent domains.
        components.queryItems = [URLQueryItem(name: "excludeDomains", value: "false")]
        let url          = components.url!

        if DebugConfig.isEnabled {
            logger.debug("[debug] fetchSync → GET \(url.absoluteString, privacy: .private) hasToken=\(self.accessToken != nil, privacy: .private)")
        }

        var request      = baseRequest(url: url)
        request.httpMethod = "GET"
        authorize(&request)

        let response: SyncResponse = try await perform(request: request, limit: ResponseLimit.sync,
                                                         callerEndsSession: true)
        if DebugConfig.isEnabled {
            logger.debug("[debug] fetchSync ← ciphers=\(response.ciphers.count, privacy: .private) folders=\(response.folders.count, privacy: .private) profileEmail=\(response.profile.email, privacy: .private) hasPrivateKey=\(response.profile.privateKey != nil, privacy: .private)")
        }
        return response
    }
}
