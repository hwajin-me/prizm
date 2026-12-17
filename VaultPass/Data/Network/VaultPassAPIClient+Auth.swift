import Foundation
import os.log

// Identity endpoints: prelogin, password and two-step token requests, token refresh.
// Split out of VaultPassAPIClient.swift; shared state and request plumbing stay there.
extension VaultPassAPIClientImpl {
    // MARK: - preLogin

    func preLogin(email: String) async throws -> PreLoginResponse {
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        // Vaultwarden 1.37 serves prelogin only under /identity (b0x42/prizm#80);
        // /api/accounts/prelogin answers 404 there.
        let url = identityRoot(base).appendingPathComponent("accounts/prelogin")

        if DebugConfig.isEnabled {
            logger.debug("[debug] preLogin → POST \(url.absoluteString, privacy: .private)")
        }

        var request = baseRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")

        let body = try JSONEncoder().encode(["email": email])
        request.httpBody = body

        let response: PreLoginResponse = try await perform(request: request)
        if DebugConfig.isEnabled {
            logger.debug("[debug] preLogin ← kdf=\(response.kdf, privacy: .private) iterations=\(response.kdfIterations, privacy: .private) memory=\(response.kdfMemory.map(String.init) ?? "nil", privacy: .private) parallelism=\(response.kdfParallelism.map(String.init) ?? "nil", privacy: .private)")
        }
        return response
    }

    // MARK: - identityToken

    func identityToken(
        email:             String,
        passwordHash:      String,
        deviceIdentifier:  String,
        twoFactorToken:    String?,
        twoFactorProvider: Int?,
        twoFactorRemember: Bool
    ) async throws -> TokenResponse {
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        let url = identityRoot(base).appendingPathComponent("connect/token")

        if DebugConfig.isEnabled {
            let isTOTP = twoFactorToken != nil
            logger.debug("[debug] identityToken → POST \(url.absoluteString, privacy: .private) 2FA=\(isTOTP, privacy: .private) provider=\(twoFactorProvider.map(String.init) ?? "nil", privacy: .private)")
        }

        var params: [String: String] = [
            "grant_type":      "password",
            "username":        email,
            "password":        passwordHash,
            "scope":           "api offline_access",
            "client_id":       ClientHeaders.clientId,
            "deviceType":      ClientHeaders.deviceType,
            "deviceIdentifier": deviceIdentifier,
            "deviceName":      "VaultPass",
        ]
        if let token    = twoFactorToken    { params["twoFactorToken"]    = token }
        if let provider = twoFactorProvider { params["twoFactorProvider"] = String(provider) }
        if twoFactorRemember                { params["twoFactorRemember"] = "true" }

        if DebugConfig.isEnabled {
            // Log all params except password (server hash) — scrubbed for security.
            let scrubbed = params.filter { $0.key != "password" }
                .sorted(by: { $0.key < $1.key })
                .map { "\($0.key)=\($0.value)" }
                .joined(separator: " | ")
            logger.debug("[debug] identityToken params (password scrubbed): \(scrubbed, privacy: .private)")
        }

        var request = baseRequest(url: url)
        request.httpMethod = "POST"
        request.setValue(
            "application/x-www-form-urlencoded",
            forHTTPHeaderField: "Content-Type"
        )
        request.httpBody = formEncoded(params)

        return try await performIdentityToken(request: request)
    }

    /// Specialized perform for the identity token endpoint.
    ///
    /// The Bitwarden identity service overloads HTTP 400 for three distinct outcomes —
    /// disambiguation requires inspecting the response body:
    ///   1. 2FA challenge (occurs on first password attempt when 2FA is enabled):
    ///      body contains `"TwoFactorProviders2"` key → throw `.twoFactorRequired`
    ///   2. Bad TOTP code (occurs on the second request when the code is wrong):
    ///      `error_description` contains "Two-factor" → throw `.twoFactorCodeInvalid`
    ///   3. Wrong password (no 2FA in play, or bad credentials at any step):
    ///      generic `invalid_grant` body → throw `.invalidCredentials`
    /// Cases 2 and 3 use the same fallthrough path because they produce the same
    /// user-facing error: re-enter your password / code.
    func performIdentityToken(request: URLRequest, sso: Bool = false) async throws -> TokenResponse {
        let (data, response) = try await load(request, limit: ResponseLimit.standard)

        guard let http = response as? HTTPURLResponse else {
            throw APIError.httpError(statusCode: 0, body: "")
        }

        logger.debug("[\(http.statusCode)] \(request.httpMethod ?? "?") \(request.url?.path ?? "")")

        if http.statusCode == 400 {
            let body = Self.errorText(data)
            if DebugConfig.isEnabled && !sso {
                if let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
                    let keys = json.keys.sorted().joined(separator: ", ")
                    logger.debug("[debug] identityToken 400 body keys: [\(keys, privacy: .private)]")
                    // error_description and message are server-generated error text, not secrets.
                    if let errorDesc = json["error_description"] as? String {
                        logger.debug("[debug] identityToken 400 error_description: \(errorDesc, privacy: .private)")
                    }
                    if let msg = json["message"] as? String {
                        logger.debug("[debug] identityToken 400 message: \(msg, privacy: .private)")
                    }
                    if let errorModel = json["errorModel"] as? [String: Any],
                       let errMsg = errorModel["message"] as? String {
                        logger.debug("[debug] identityToken 400 errorModel.message: \(errMsg, privacy: .private)")
                    }
                } else {
                    logger.debug("[debug] identityToken 400 body (non-JSON): \(body.prefix(200), privacy: .private)")
                }
            }
            // Parse the error body to determine the specific error type.
            if let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
                // 2FA challenge: server returns TwoFactorProviders2 dict with available providers.
                if let providers2 = json["TwoFactorProviders2"] as? [String: Any] {
                    let providerTypes = providers2.keys.compactMap { Int($0) }
                    if DebugConfig.isEnabled {
                        logger.debug("[debug] identityToken → 2FA required, providers: \(providerTypes, privacy: .private)")
                    }
                    throw IdentityTokenError.twoFactorRequired(providers: providerTypes)
                }
                // Invalid TOTP code or wrong password.
                if let errorDesc = json["error_description"] as? String {
                    if errorDesc.contains("Two-factor") || errorDesc.contains("two factor") {
                        if DebugConfig.isEnabled {
                            logger.debug("[debug] identityToken → 2FA code invalid (error_description match)")
                        }
                        throw IdentityTokenError.twoFactorCodeInvalid
                    }
                }
            }
            // Generic invalid_grant (wrong email/password).
            if DebugConfig.isEnabled {
                logger.debug("[debug] identityToken → invalidCredentials (generic 400)")
            }
            throw IdentityTokenError.invalidCredentials
        }

        guard (200..<300).contains(http.statusCode) else {
            let body = Self.errorText(data)
            logger.error("HTTP \(http.statusCode) for \(request.url?.path ?? "unknown")")
            throw APIError.httpError(statusCode: http.statusCode, body: sso ? "Single sign-on failed." : body)
        }

        if sso {
            guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else { throw SSOError.unavailable }
            try SSODecryptionPolicy.validate(object)
        }
        do {
            let tokenResponse = try JSONDecoder().decode(TokenResponse.self, from: data)
            if DebugConfig.isEnabled {
                // Log which fields are present — never log token values.
                let hasKey         = tokenResponse.key != nil
                let hasKdf         = tokenResponse.kdf != nil
                let hasUserId      = tokenResponse.userId != nil
                let hasEmail       = tokenResponse.email != nil
                let has2FA         = tokenResponse.twoFactorProviders != nil
                logger.debug("[debug] identityToken ← key=\(hasKey, privacy: .private) kdf=\(hasKdf, privacy: .private) userId=\(hasUserId, privacy: .private) email=\(hasEmail, privacy: .private) 2fa=\(has2FA, privacy: .private)")
            }
            return tokenResponse
        } catch {
            logger.error("Decoding failed for TokenResponse: \(error.localizedDescription)")
            if DebugConfig.isEnabled {
                // Keys only: a token response body holds access and refresh tokens.
                let keys = (try? JSONSerialization.jsonObject(with: data) as? [String: Any])?.keys.sorted().joined(separator: ", ")
                logger.debug("[debug] TokenResponse body keys: \(keys ?? "(not a JSON object, \(data.count) bytes)", privacy: .private)")
            }
            throw APIError.decodingFailed
        }
    }

    // MARK: - refreshAccessToken

    func refreshAccessToken(refreshToken: String) async throws -> (accessToken: String, refreshToken: String?) {
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        let url = identityRoot(base).appendingPathComponent("connect/token")

        if DebugConfig.isEnabled {
            logger.debug("[debug] refreshAccessToken → POST \(url.absoluteString, privacy: .private)")
        }

        let params: [String: String] = [
            "grant_type":    "refresh_token",
            "refresh_token": refreshToken,
            "client_id":     ClientHeaders.clientId,
        ]

        var request = baseRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.httpBody = formEncoded(params)

        let epoch = sessionEpoch
        let tokenResponse: TokenResponse = try await perform(request: request)
        // After a lock or account switch this token must not replace the newer session's one.
        // The caller still persists it: the server may have rotated the refresh token.
        if epoch == sessionEpoch { accessToken = tokenResponse.accessToken }

        if DebugConfig.isEnabled {
            logger.debug("[debug] refreshAccessToken ← new token obtained")
        }
        return (tokenResponse.accessToken, tokenResponse.refreshToken)
    }
}
