import Foundation

/// Successful SSO authenticates the account but leaves the vault locked.
@MainActor
protocol SSOLogin: AnyObject {
    func discover(serverURL: String, identifier: String) async throws
    func execute(serverURL: String, identifier: String) async throws -> Account
    func cancel()
}

enum SSOError: LocalizedError, Equatable {
    case cancelled, invalidCallback, unavailable, unsupportedDecryption
    var errorDescription: String? {
        switch self {
        case .cancelled: "Single sign-on was cancelled."
        case .invalidCallback: "The single sign-on response could not be verified. Please try again."
        case .unavailable: "Single sign-on is unavailable. Check the server and organization identifier."
        case .unsupportedDecryption: "Key Connector and trusted-device decryption are not supported yet. Use an account with a master password."
        }
    }
}
