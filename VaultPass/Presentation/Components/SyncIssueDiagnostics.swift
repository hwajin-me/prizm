import Foundation

/// Diagnostics contain no item names, values, credentials or raw errors.
nonisolated enum SyncIssueDiagnostics {
    static func blocksEditing(_ issue: CipherDecryptionFailure) -> Bool {
        issue.blocksEditing
    }

    static func text(_ issue: CipherDecryptionFailure) -> String {
        let type = [1: "Login", 2: "Secure Note", 3: "Card", 4: "Identity", 5: "SSH Key"][issue.cipherType] ?? "Unknown type (\(issue.cipherType))"
        let reason: String
        switch issue.reason {
        case let code where code.hasPrefix("unsupportedCipherType("): reason = "needs a newer version"
        case "partialDecryption": reason = blocksEditing(issue) ? "Some fields could not be decrypted; this item is read-only" : "Some attachments, passkeys or password history could not be decrypted; the item can still be edited"
        case "nameUndecryptable": reason = "Item name could not be decrypted"
        case "cipherKeyUnwrapFailed": reason = "Item encryption key could not be opened"
        case "organizationKeyUnavailable": reason = "Organization key is unavailable"
        case "macMismatch": reason = "Encrypted data failed its integrity check"
        case "malformedEncString": reason = "Encrypted data is malformed"
        case "wrongKeyType": reason = "Unsupported encryption format"
        default: reason = "Encrypted data could not be read"
        }
        let labels = issue.failedFieldNames.map { field -> String in
            let known = ["name": "Name", "notes": "Notes", "login.username": "Username",
                         "login.password": "Password", "login.uris": "Websites", "login.totp": "Verification Code",
                         "number": "Card Number", "username": "Username", "password": "Password",
                         "totp": "Verification Code", "uri": "Website", "brand": "Card Brand",
                         "code": "Security Code", "cardholderName": "Cardholder Name",
                         "expMonth": "Expiration Month", "expYear": "Expiration Year",
                         "card.number": "Card Number", "card.code": "Security Code", "customFields": "Custom Fields"]
            if let label = known[field] { return label }
            if field.hasPrefix("passkey.") { return "Passkey" }
            if field.hasPrefix("attachment.") { return "Attachment" }
            if field.hasPrefix("Custom field ") || field.hasPrefix("field.") { return "Custom Field" }
            return field == "Password history" ? "Password History" : "Other field"
        }
        return "\(type) · \(issue.cipherID.prefix(8)) · \(reason)"
            + (labels.isEmpty ? "" : "\nAffected fields: " + labels.joined(separator: ", "))
    }
}
