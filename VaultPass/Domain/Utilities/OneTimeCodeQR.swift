import Foundation

/// Finds QR code payloads in an image. Implemented in the Data layer with Vision.
///
/// Implementations must not log, persist or cache the image or the payloads: a setup key QR
/// is the one-time-code secret itself.
nonisolated protocol OneTimeCodeQRDetecting: Sendable {
    /// - Parameter imageData: Encoded image bytes (PNG, JPEG, HEIC, TIFF, PDF page).
    /// - Returns: The text of every QR code found, in reading order. Empty when none.
    /// - Throws: `OneTimeCodeQRError.imageTooLarge` or `.unreadableImage`.
    func qrPayloads(in imageData: Data) async throws -> [String]
}

nonisolated enum OneTimeCodeQRError: LocalizedError, Equatable {
    case imageTooLarge
    case unreadableImage
    case noQRCode
    case notOneTimeCode
    case counterBased
    case migrationExport
    case invalidSetupKey

    var errorDescription: String? {
        switch self {
        case .imageTooLarge: "The image is too large. Use a screenshot of just the QR code."
        case .unreadableImage: "VaultPass could not read that image."
        case .noQRCode: "No QR code was found in the image."
        case .notOneTimeCode: "The QR code is not a one-time code setup key."
        case .counterBased: "This is a counter-based (HOTP) code. VaultPass supports time-based (TOTP) codes only."
        case .migrationExport: "This Google Authenticator export has no time-based accounts VaultPass can use."
        case .invalidSetupKey: "The QR code contains a one-time code setup key VaultPass cannot use."
        }
    }
}

/// One usable time-based setup key found in a QR code.
nonisolated struct OneTimeCodeSetup: Equatable, Identifiable {
    /// The full `otpauth://totp/…` URI, stored as the item's TOTP value.
    let uri: String
    let issuer: String?
    let account: String?
    var id: String { uri }

    /// "Issuer (account)" for choosing between several codes.
    var title: String {
        switch (issuer, account) {
        case let (issuer?, account?): "\(issuer) (\(account))"
        case let (issuer?, nil): issuer
        case let (nil, account?): account
        default: "One-time code"
        }
    }
}

nonisolated enum OneTimeCodeQR {
    /// Larger files are refused before decoding.
    static let maxImageBytes = 25 * 1_024 * 1_024
    /// Images are downscaled to this before detection, which bounds memory and time.
    static let maxPixelDimension = 4_096

    /// Keeps only `otpauth://totp` payloads that `TOTPSeedParser` accepts, without duplicates.
    /// When none qualifies, throws the most specific reason so the message can say what to do.
    static func setups(from payloads: [String]) throws -> [OneTimeCodeSetup] {
        guard !payloads.isEmpty else { throw OneTimeCodeQRError.noQRCode }
        var seen = Set<String>()
        var accepted: [OneTimeCodeSetup] = []
        var sawHOTP = false, sawMigration = false, sawInvalidTOTP = false
        var migrationError: AuthenticatorMigrationError?
        for raw in payloads {
            let payload = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            let lower = payload.lowercased()
            if AuthenticatorMigration.isMigrationLink(payload) {
                sawMigration = true
                // A Google Authenticator export: each account becomes a choice; the caller
                // asks which one when there are several.
                do {
                    for account in try AuthenticatorMigration.parse(payload).accounts
                    where seen.insert(account.uri).inserted {
                        accepted.append(OneTimeCodeSetup(uri: account.uri, issuer: account.issuer, account: account.account))
                    }
                } catch let error as AuthenticatorMigrationError {
                    migrationError = error
                }
                continue
            }
            if lower.hasPrefix("otpauth://hotp") { sawHOTP = true; continue }
            guard lower.hasPrefix("otpauth://totp") else { continue }
            guard (try? TOTPSeedParser.parse(payload)) != nil else { sawInvalidTOTP = true; continue }
            guard seen.insert(payload).inserted else { continue }
            let label = Self.label(of: payload)
            accepted.append(OneTimeCodeSetup(uri: payload, issuer: label.issuer, account: label.account))
        }
        if !accepted.isEmpty { return accepted }
        if let migrationError { throw migrationError }
        if sawMigration { throw OneTimeCodeQRError.migrationExport }
        if sawHOTP { throw OneTimeCodeQRError.counterBased }
        if sawInvalidTOTP { throw OneTimeCodeQRError.invalidSetupKey }
        throw OneTimeCodeQRError.notOneTimeCode
    }

    /// Issuer and account from `otpauth://totp/Issuer:account?issuer=Issuer` (Key URI Format).
    /// The `issuer` parameter wins over the label prefix, as the format recommends.
    static func label(of uri: String) -> (issuer: String?, account: String?) {
        guard let components = URLComponents(string: uri) else { return (nil, nil) }
        let path = components.path.hasPrefix("/") ? String(components.path.dropFirst()) : components.path
        var labelIssuer: String?
        var account: String? = path
        if let colon = path.firstIndex(of: ":") {
            labelIssuer = String(path[..<colon])
            account = String(path[path.index(after: colon)...])
        }
        let parameter = components.queryItems?.first { $0.name.lowercased() == "issuer" }?.value
        func clean(_ value: String?) -> String? {
            let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            return trimmed.isEmpty ? nil : trimmed
        }
        return (clean(parameter) ?? clean(labelIssuer), clean(account))
    }
}
