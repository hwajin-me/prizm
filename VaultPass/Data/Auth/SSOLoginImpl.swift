import Foundation

@MainActor
final class SSOLoginImpl: SSOLogin {
    private let auth: any AuthRepository
    private let api: any SSOAPIClient
    private let browser = SSOBrowser()
    private var generation = 0
    init(auth: any AuthRepository, api: any SSOAPIClient) { self.auth = auth; self.api = api }
    func discover(serverURL: String, identifier: String) async throws {
        let environment = try environment(serverURL)
        _ = try await api.ssoPrevalidate(environment: environment, identifier: identifier)
    }
    func execute(serverURL: String, identifier: String) async throws -> Account {
        let attempt = generation
        let initialAccount = auth.storedAccount()
        let initialEnvironment = auth.serverEnvironment
        let environment = try environment(serverURL)
        let token = try await api.ssoPrevalidate(environment: environment, identifier: identifier)
        try Task.checkCancellation()
        guard attempt == generation else { throw SSOError.cancelled }
        let verifier = try SSOPKCE.random()
        let state = try SSOPKCE.random()
        let url = try SSORequest.authorize(identity: environment.identityURL, identifier: identifier, token: token, state: state, challenge: SSOPKCE.challenge(verifier), clientID: VaultPassAPIClientImpl.ClientHeaders.clientId)
        let callback = try await browser.open(url)
        let code = try SSORequest.code(from: callback, state: state)
        try Task.checkCancellation()
        guard attempt == generation else { throw SSOError.cancelled }
        guard auth.storedAccount() == initialAccount, auth.serverEnvironment == initialEnvironment else { throw SyncError.sessionChanged }
        try await auth.setServerEnvironment(environment)
        try Task.checkCancellation()
        guard attempt == generation else { throw SSOError.cancelled }
        return try await auth.completeSSO(code: code, verifier: verifier)
    }
    func cancel() { generation += 1; browser.cancel() }
    private func environment(_ server: String) throws -> ServerEnvironment {
        try auth.validateServerURL(server)
        guard let url = URL(string: server), url.user == nil, url.password == nil, url.query == nil, url.fragment == nil else { throw AuthError.invalidURL }
        return ServerEnvironment(base: url)
    }
}
