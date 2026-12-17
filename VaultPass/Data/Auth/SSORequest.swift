import CryptoKit
import Foundation
import Security

/// RFC 7636, S256. All randomness and hashing stay in Data.
nonisolated enum SSOPKCE {
    static func random() throws -> String {
        var bytes = [UInt8](repeating: 0, count: 48)
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else {
            throw SSOError.unavailable
        }
        return encode(Data(bytes))
    }
    static func challenge(_ verifier: String) -> String { encode(Data(SHA256.hash(data: Data(verifier.utf8)))) }
    private static func encode(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }
}

nonisolated enum SSORequest {
    static let redirect = "bitwarden://sso-callback"
    static func authorize(identity: URL, identifier: String, token: String, state: String, challenge: String, clientID: String) throws -> URL {
        var parts = URLComponents(url: identity.appendingPathComponent("connect/authorize"), resolvingAgainstBaseURL: false)
        parts?.queryItems = ["client_id": clientID, "redirect_uri": redirect,
            "response_type": "code", "scope": "api offline_access", "state": state,
            "code_challenge": challenge, "code_challenge_method": "S256", "response_mode": "query",
            "domain_hint": identifier, "ssoToken": token].map { URLQueryItem(name: $0.key, value: $0.value) }
        guard let url = parts?.url else { throw SSOError.unavailable }
        return url
    }
    static func code(from url: URL, state: String) throws -> String {
        guard url.scheme == "bitwarden", url.host == "sso-callback", url.path.isEmpty,
              let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems,
              items.filter({ $0.name == "state" }).count == 1,
              items.first(where: { $0.name == "state" })?.value == state,
              !items.contains(where: { $0.name == "error" }),
              items.filter({ $0.name == "code" }).count == 1,
              let code = items.first(where: { $0.name == "code" })?.value, !code.isEmpty else {
            throw SSOError.invalidCallback
        }
        return code
    }
}
