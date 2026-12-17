import Foundation

/// Limits for vault files the user picks or writes.
nonisolated enum VaultFilePolicy {
    /// A password-protected export is only as strong as its password; the file may leave this Mac.
    static let minimumPasswordLength = 12
    /// Larger than any realistic export of `CredentialExchangeLimits.maximumImportItems` items,
    /// small enough that reading it into memory is harmless.
    static let maximumFileBytes = 64 * 1024 * 1024

    /// Characters (Unicode scalars) in a UTF-8 password, counted without making a `String` copy:
    /// every byte that is not a continuation byte (10xxxxxx) starts a scalar.
    static func passwordLength(_ utf8: Data) -> Int {
        utf8.reduce(0) { $0 + ($1 & 0xC0 == 0x80 ? 0 : 1) }
    }

    static func validateExportPassword(_ password: Data, confirmation: Data) throws {
        guard !password.isEmpty else { throw VaultFileExportError.passwordRequired }
        guard passwordLength(password) >= minimumPasswordLength else {
            throw VaultFileExportError.passwordTooShort(minimumPasswordLength)
        }
        guard password == confirmation else { throw VaultFileExportError.passwordsDoNotMatch }
    }
}

/// How "Export Vault…" writes the file.
nonisolated enum VaultExportFormat: Equatable, Hashable, Sendable, CaseIterable, Identifiable {
    /// Bitwarden's password-protected encrypted JSON. The default.
    case passwordProtectedJSON
    /// Bitwarden's unencrypted JSON. Offered only behind an explicit warning.
    case plainJSON

    var id: Self { self }

    var title: String {
        switch self {
        case .passwordProtectedJSON: "Encrypted with a file password (Bitwarden JSON)"
        case .plainJSON: "Not encrypted (Bitwarden JSON)"
        }
    }
}

/// What an export wrote and what it left out.
nonisolated struct VaultExportSummary: Equatable, Sendable {
    var exportedItems = 0
    var exportedFolders = 0
    /// Organization items stay with the organization, as in Bitwarden's personal vault export.
    var skippedOrganizationItems = 0
    var skippedAttachments = 0
    /// Passkey private keys never leave VaultPass's encrypted items in a readable form.
    var skippedPasskeys = 0
    /// Items not written because some fields did not decrypt: an empty value in a backup would
    /// look like the real one and replace it on restore.
    var skippedUnreadableItems = 0

    var description: String {
        var text = "Exported \(exportedItems) \(exportedItems == 1 ? "item" : "items") and \(exportedFolders) \(exportedFolders == 1 ? "folder" : "folders")."
        let skipped = [("organization items", skippedOrganizationItems), ("attachments", skippedAttachments),
                       ("passkeys", skippedPasskeys),
                       ("items with fields that could not be decrypted", skippedUnreadableItems)].filter { $0.1 > 0 }.map { "\($0.1) \($0.0)" }
        if !skipped.isEmpty { text += " Not included: " + skipped.joined(separator: ", ") + "." }
        return text
    }
}

/// A read vault file, ready for the import review.
nonisolated struct VaultFileImport {
    var preview: CredentialImportPreview
    /// True for a password-protected file. A file that was not encrypted is offered for the Trash.
    var fileIsEncrypted: Bool
}

nonisolated enum VaultFileImportError: Error, LocalizedError, Equatable {
    case unreadableFile
    case unsupportedFormat
    case tooLarge
    case malformedData
    /// Password-protected: ask for the file password and try again.
    case passwordRequired
    case wrongPassword
    /// Bitwarden's "account restricted" export: only that Bitwarden account can open it.
    case accountRestricted
    /// The file asks for key derivation settings outside the range VaultPass accepts.
    case unsupportedEncryption

    var errorDescription: String? {
        switch self {
        case .unreadableFile: "The file could not be read as UTF-8 text. Choose it again, or export it again from the other app."
        case .unsupportedFormat:
            "This is not a Bitwarden JSON or CSV export, or a Chrome, Safari or Firefox passwords file. Nothing was imported."
        case .tooLarge: "The file is larger than VaultPass reads for an import. Export fewer items and try again."
        case .malformedData: "The file is damaged or incomplete. Nothing was imported."
        case .passwordRequired: "This export is protected with a file password. Enter it to continue."
        case .wrongPassword: "The file password is incorrect."
        case .accountRestricted:
            "This export is locked to a Bitwarden account and only that account can open it. In Bitwarden, export again and choose “Password protected”."
        case .unsupportedEncryption: "The file uses encryption settings VaultPass does not accept. Nothing was imported."
        }
    }
}

nonisolated enum VaultFileExportError: Error, LocalizedError, Equatable {
    case passwordRequired
    case passwordTooShort(Int)
    case passwordsDoNotMatch
    case nothingToExport
    case writeFailed
    /// The master password cannot be checked here, and an export never runs without that check.
    case verificationUnavailable

    var errorDescription: String? {
        switch self {
        case .passwordRequired: "Enter a file password for the encrypted export."
        case .passwordTooShort(let length): "Use a file password of at least \(length) characters."
        case .passwordsDoNotMatch: "The file passwords do not match."
        case .nothingToExport: "There are no items in your personal vault to export."
        case .writeFailed: "The export file could not be written. Nothing was saved; choose another location."
        case .verificationUnavailable: "Exporting needs your master password, which cannot be checked here. Open Import & Export from the VaultPass window."
        }
    }
}

/// Reads a Bitwarden JSON (plain or password-protected), Bitwarden CSV or browser passwords
/// CSV file chosen by the user, in memory only.
@MainActor
protocol ImportVaultFileUseCase {
    /// Throws `VaultFileImportError.passwordRequired` for a protected file read without a password.
    func execute(fileURL: URL, password: Data?) async throws -> VaultFileImport
    /// Moves an unencrypted file to the Trash, where the user can still restore it.
    func moveToTrash(fileURL: URL) async throws
}

/// Writes the personal vault to a file the user chose. The caller has verified the master password.
@MainActor
protocol ExportVaultFileUseCase {
    /// `password` is the file password; required for `.passwordProtectedJSON`, ignored otherwise.
    func execute(to destination: URL, format: VaultExportFormat, password: Data?) async throws -> VaultExportSummary
}
