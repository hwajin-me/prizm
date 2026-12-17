import Foundation

protocol SSOAPIClient: Actor {
    func ssoPrevalidate(environment: ServerEnvironment, identifier: String) async throws -> String
    func ssoToken(code: String, verifier: String, deviceIdentifier: String) async throws -> TokenResponse
}

extension VaultPassAPIClientImpl: SSOAPIClient {
    func ssoPrevalidate(environment: ServerEnvironment, identifier: String) async throws -> String {
        var parts = URLComponents(url: environment.identityURL.appendingPathComponent("sso/prevalidate"), resolvingAgainstBaseURL: false)
        parts?.queryItems = [URLQueryItem(name: "domainHint", value: identifier)]
        guard let url = parts?.url else { throw SSOError.unavailable }
        // No logging of the URL: the query and response carry authentication material.
        let (data, response) = try await load(baseRequest(url: url), limit: ResponseLimit.standard)
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode),
              let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let token = (object["token"] ?? object["Token"]) as? String, !token.isEmpty else {
            throw SSOError.unavailable
        }
        return token
    }

    func ssoToken(code: String, verifier: String, deviceIdentifier: String) async throws -> TokenResponse {
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        var request = baseRequest(url: identityRoot(base).appendingPathComponent("connect/token"))
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.httpBody = formEncoded(Self.ssoTokenParameters(code: code, verifier: verifier, deviceIdentifier: deviceIdentifier))
        return try await performIdentityToken(request: request, sso: true)
    }

    static func ssoTokenParameters(code: String, verifier: String, deviceIdentifier: String) -> [String: String] {
        ["grant_type": "authorization_code", "code": code, "code_verifier": verifier,
         "redirect_uri": SSORequest.redirect, "scope": "api offline_access", "client_id": ClientHeaders.clientId,
         "deviceType": ClientHeaders.deviceType, "deviceIdentifier": deviceIdentifier, "deviceName": "VaultPass"]
    }
}

nonisolated enum SSODecryptionPolicy {
    static func validate(_ object: [String: Any]) throws {
        let normalized = Dictionary(object.map { ($0.key.lowercased(), $0.value) }, uniquingKeysWith: { first, _ in first })
        if let url = normalized["keyconnectorurl"] as? String, !url.isEmpty { throw SSOError.unsupportedDecryption }
        if let options = normalized["userdecryptionoptions"] as? [String: Any] {
            let fields = Dictionary(options.map { ($0.key.lowercased(), $0.value) }, uniquingKeysWith: { first, _ in first })
            if fields["keyconnectoroption"] != nil || fields["trusteddeviceoption"] != nil || fields["hasmasterpassword"] as? Bool == false {
                throw SSOError.unsupportedDecryption
            }
        }
        guard let key = normalized["key"] as? String, !key.isEmpty else { throw SSOError.unsupportedDecryption }
    }
}
