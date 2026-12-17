import Foundation

/// The extension's link to the VaultPass app: the existing authenticated Unix socket
/// (`SafariSocket`: App Group path, audit-token and code-signature checks on both sides, nonce
/// echo, re-checked before every request on the kept connection). Messages keep the format the app's `SafariFillRequest` / `SafariSignInRequest`
/// decoders validate; nothing about that authentication changed with the App Extension.
nonisolated struct SafariAppClient: Sendable {
    /// Replaced in tests. The default reuses one verified connection; its blocking I/O runs
    /// on the connection's own queue, never on the main actor or the cooperative pool.
    var transport: @Sendable (Data) async throws -> Data = { data in
        try await SafariConnection.shared.request(data)
    }
    /// Connects ahead of the first request. Does nothing unless the extension sets it, so
    /// tests never open the real socket.
    var warm: @Sendable () -> Void = {}

    /// Sends one message; the reply must be a JSON object with `version` 1.
    func request(_ payload: [String: SafariJSON]) async throws -> [String: SafariJSON] {
        var message = payload
        message["version"] = .number(1)
        let data = try JSONSerialization.data(withJSONObject: message.mapValues(\.foundation))
        let reply = try await transport(data)
        guard let object = try JSONSerialization.jsonObject(with: reply) as? [String: Any],
              case .object(let decoded)? = SafariJSON(foundation: object), decoded["version"]?.number == 1 else {
            throw SafariFillError.invalid
        }
        return decoded
    }
}
