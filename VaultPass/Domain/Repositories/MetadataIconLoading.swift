import Foundation

/// Downloads a custom item icon from an HTTPS address the user (or a share) supplied.
/// Implemented in the Data layer; Presentation only sees this protocol.
nonisolated protocol MetadataIconLoading: Sendable {
    /// The icon bytes, at most `MetadataIconError.maximumBytes`.
    func fetch(_ url: URL) async throws -> Data
}

/// Why a custom icon could not be shown. Messages never contain the address.
nonisolated enum MetadataIconError: LocalizedError, Equatable {
    case insecureAddress
    case unavailable
    case tooLarge
    case notAnImage

    static let maximumBytes = 2 * 1024 * 1024

    var errorDescription: String? {
        switch self {
        case .insecureAddress: "The custom icon address must use HTTPS, without a user name or password, and be on the internet or on your own server."
        case .unavailable: "The custom icon could not be downloaded. Check the address or try again later."
        case .tooLarge: "The custom icon is larger than 2 MB."
        case .notAnImage: "The custom icon address does not point to an image."
        }
    }
}
