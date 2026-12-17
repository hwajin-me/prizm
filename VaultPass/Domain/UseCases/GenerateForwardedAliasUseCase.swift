import Foundation

/// Creates one alias at one email forwarding service. One small client per service lives in
/// the Data layer (`EmailForwarders.swift`), each with the endpoint it calls.
nonisolated protocol EmailForwarderClient: Sendable {
    func createAlias(_ request: ForwarderRequest) async throws -> String
}

/// The forwarder API tokens. Stored in the Keychain by the Data layer, never logged.
nonisolated protocol ForwarderTokenStore: Sendable {
    func token(for service: EmailForwarderService) throws -> String?
    /// Saves the token; an empty token removes it.
    func setToken(_ token: String, for service: EmailForwarderService) throws
}

/// Makes a forwarded email alias with the service and settings the user chose.
nonisolated protocol GenerateForwardedAliasUseCase: Sendable {
    func execute(preferences: UsernameGeneratorPreferences, website: String?) async throws -> String
}

/// Checks the settings, reads the token and calls the chosen service's client. Errors are
/// `ForwarderError`, with the service's own message where it sent one.
nonisolated struct ForwardedAliasGenerator: GenerateForwardedAliasUseCase {
    let clients: [EmailForwarderService: any EmailForwarderClient]
    let tokens: any ForwarderTokenStore

    func execute(preferences: UsernameGeneratorPreferences, website: String?) async throws -> String {
        guard let service = preferences.forwarder, let client = clients[service] else {
            throw ForwarderError.noServiceChosen
        }
        guard let token = try tokens.token(for: service)?.trimmingCharacters(in: .whitespacesAndNewlines),
              !token.isEmpty else {
            throw ForwarderError.missingToken(service)
        }
        let domain = preferences.forwarderDomain.trimmingCharacters(in: .whitespacesAndNewlines)
        if service.requiresDomain && domain.isEmpty { throw ForwarderError.missingDomain(service) }
        var server: URL?
        let serverText = preferences.forwarderServer.trimmingCharacters(in: .whitespacesAndNewlines)
        if service.allowsCustomServer && !serverText.isEmpty {
            // The token goes to this server: only https, so it never travels in the clear.
            guard let url = URL(string: serverText), url.scheme?.lowercased() == "https", url.host() != nil else {
                throw ForwarderError.invalidServer(service)
            }
            server = url
        }
        let request = ForwarderRequest(service: service, token: token, domain: domain.isEmpty ? nil : domain,
                                       serverURL: server, website: website?.isEmpty == true ? nil : website)
        return try await client.createAlias(request)
    }
}
