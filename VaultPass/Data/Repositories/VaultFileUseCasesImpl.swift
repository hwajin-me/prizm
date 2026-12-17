import Foundation
import os

/// Reads a vault file the user picked — Bitwarden JSON (plain or password-protected), Bitwarden
/// CSV, or a Chrome, Safari or Firefox passwords CSV — entirely in memory.
///
/// Security goal: the file is read once and never copied, no part of it is written to disk, and
/// nothing from it is logged; the read buffers are overwritten once parsed. A password-protected
/// file is opened through the crypto service (`PasswordProtectedExportCrypto`), and a wrong
/// password is told apart from a damaged file before any plaintext exists. Swift strings derived
/// from the file live only as long as the import preview, which is discarded on lock.
@MainActor
struct VaultFileImportUseCaseImpl: ImportVaultFileUseCase {
    let vault: any VaultRepository
    let crypto: any VaultPassCryptoService
    var maximumBytes: Int
    private let logger = Logger(subsystem: "com.vaultpass", category: "VaultFileImport")

    init(vault: any VaultRepository, crypto: any VaultPassCryptoService, maximumBytes: Int = VaultFilePolicy.maximumFileBytes) {
        self.vault = vault
        self.crypto = crypto
        self.maximumBytes = maximumBytes
    }

    nonisolated struct ReadResult {
        var batch: CredentialImportBatch
        var encrypted: Bool
    }

    func execute(fileURL: URL, password: Data?) async throws -> VaultFileImport {
        try Task.checkCancellation()
        guard !(await vault.isReadOnly()) else { throw VaultAccessError.readOnly }
        let generation = await vault.sessionGeneration
        let crypto = crypto
        let maximumBytes = maximumBytes
        let result: ReadResult
        do {
            // Off the main actor: the key derivation of a protected file takes a moment by design.
            result = try await Task.detached(priority: .userInitiated) {
                try Self.read(fileURL, password: password, crypto: crypto, maximumBytes: maximumBytes)
            }.value
        } catch let error as VaultFileImportError {
            logger.error("Vault file import refused: \(String(describing: error), privacy: .public)")
            throw error
        } catch let error as CredentialExchangeError {
            logger.error("Vault file import refused: too many items")
            throw error
        }
        try Task.checkCancellation()
        guard generation == (await vault.sessionGeneration) else { throw VaultError.vaultLocked }
        guard !(await vault.isReadOnly()) else { throw VaultAccessError.readOnly }
        logger.info("Vault file prepared for review (\(result.encrypted ? "protected" : "unprotected", privacy: .public))")
        let preview = try await CredentialImportReview.preview(result.batch, vault: vault, generation: generation)
        return VaultFileImport(preview: preview, fileIsEncrypted: result.encrypted)
    }

    func moveToTrash(fileURL: URL) async throws {
        let scoped = fileURL.startAccessingSecurityScopedResource()
        defer { if scoped { fileURL.stopAccessingSecurityScopedResource() } }
        do {
            try FileManager.default.trashItem(at: fileURL, resultingItemURL: nil)
            logger.info("Imported vault file moved to the Trash")
        } catch {
            logger.error("Moving the imported vault file to the Trash failed")
            throw VaultFileImportError.unreadableFile
        }
    }

    /// Reads, decrypts when needed, and maps one file. Synchronous and separate so tests can
    /// drive it with files in a temporary directory.
    nonisolated static func read(_ url: URL, password: Data?, crypto: any VaultPassCryptoService,
                                 maximumBytes: Int) throws -> ReadResult {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        let size = (try? url.resourceValues(forKeys: [.fileSizeKey]))?.fileSize ?? 0
        guard size <= maximumBytes else { throw VaultFileImportError.tooLarge }
        guard var data = try? Data(contentsOf: url) else { throw VaultFileImportError.unreadableFile }
        defer { data.wipe() }
        guard data.count <= maximumBytes else { throw VaultFileImportError.tooLarge }
        // Whitespace and a UTF-8 byte-order mark may precede the content.
        let skipped: Set<UInt8> = [0x20, 0x09, 0x0A, 0x0D, 0xEF, 0xBB, 0xBF]
        guard data.first(where: { !skipped.contains($0) }) == UInt8(ascii: "{") else {
            return ReadResult(batch: try CSVVaultFileMapper.batch(data: data), encrypted: false)
        }
        guard let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
            throw VaultFileImportError.malformedData
        }
        guard (root["encrypted"] as? Bool) == true else {
            return ReadResult(batch: try map(root), encrypted: false)
        }
        // Bitwarden's other encrypted kind is sealed with the account's own key.
        guard (root["passwordProtected"] as? Bool) == true else { throw VaultFileImportError.accountRestricted }
        guard let password, !password.isEmpty else { throw VaultFileImportError.passwordRequired }
        var inner: Data
        do {
            inner = try crypto.openPasswordProtectedExport(root, password: password)
        } catch PasswordProtectedExportCrypto.Failure.wrongPassword {
            throw VaultFileImportError.wrongPassword
        } catch PasswordProtectedExportCrypto.Failure.unsupportedKdf {
            throw VaultFileImportError.unsupportedEncryption
        } catch {
            throw VaultFileImportError.malformedData
        }
        defer { inner.wipe() }
        guard let innerRoot = (try? JSONSerialization.jsonObject(with: inner)) as? [String: Any],
              (innerRoot["encrypted"] as? Bool) != true else { throw VaultFileImportError.malformedData }
        return ReadResult(batch: try map(innerRoot), encrypted: true)
    }

    nonisolated private static func map(_ root: [String: Any]) throws -> CredentialImportBatch {
        guard root["items"] != nil else { throw VaultFileImportError.unsupportedFormat }
        do {
            var batch = try BitwardenExportMapper.batch(root: root)
            CredentialImportReview.removeRepeatedPasskeys(&batch)
            return batch
        } catch BitwardenExportMapper.Failure.tooManyItems(let limit) {
            throw CredentialExchangeError.limitExceeded(limit)
        } catch {
            throw VaultFileImportError.malformedData
        }
    }
}

/// Writes the personal vault as Bitwarden JSON to a location the user chose, after the caller
/// re-verified the master password.
///
/// Security goal: by default the file is Bitwarden's password-protected export (see
/// `PasswordProtectedExportCrypto`); plaintext JSON is written only when the user picked it behind
/// a warning. Plaintext never reaches a temporary file: the encrypted export is written atomically
/// (its temporary file holds ciphertext), the plain one in place into a file narrowed to 0600 first,
/// and a failed plain write removes only what it wrote. A cancelled export, or one whose vault was
/// locked or switched while the file was prepared, writes nothing. Organization items stay with the organization,
/// as in Bitwarden's personal export; items in the trash are not exported. Nothing is logged but
/// the format and counts.
@MainActor
struct VaultFileExportUseCaseImpl: ExportVaultFileUseCase {
    let vault: any VaultRepository
    let crypto: any VaultPassCryptoService
    let kdf: KdfParams
    private let logger = Logger(subsystem: "com.vaultpass", category: "VaultFileExport")

    init(vault: any VaultRepository, crypto: any VaultPassCryptoService,
         kdf: KdfParams = PasswordProtectedExportCrypto.defaultKdf) {
        self.vault = vault
        self.crypto = crypto
        self.kdf = kdf
    }

    func execute(to destination: URL, format: VaultExportFormat, password: Data?) async throws -> VaultExportSummary {
        try Task.checkCancellation()
        if format == .passwordProtectedJSON {
            guard let password, !password.isEmpty else { throw VaultFileExportError.passwordRequired }
            guard VaultFilePolicy.passwordLength(password) >= VaultFilePolicy.minimumPasswordLength else {
                throw VaultFileExportError.passwordTooShort(VaultFilePolicy.minimumPasswordLength)
            }
        }
        let generation = await vault.sessionGeneration
        // Archived items are part of the vault and must survive an export and re-import.
        let items = try await vault.itemsIncludingArchived()
        let folders = try await vault.folders()
        let policies = try await vault.effectivePolicies()
        // Every read above belongs to the session whose master password was re-verified.
        guard generation == (await vault.sessionGeneration) else { throw VaultError.vaultLocked }
        let current = items.filter { !$0.isDeleted }
        let personal = current.filter { $0.organizationId == nil }
        let complete = personal.filter { !$0.hasUnreadableFields }
        guard !complete.isEmpty else { throw VaultFileExportError.nothingToExport }
        // This export writes personal items only, so the policy refuses all of it.
        if let refusal = PolicyEvaluator.exportRefusal(organizationIds: personal.map(\.organizationId), policies: policies) {
            throw VaultError.policyForbids(refusal)
        }
        let crypto = crypto
        let kdf = kdf
        let preparing = Task.detached(priority: .userInitiated) {
            try Self.prepare(items: complete, folders: folders, format: format, password: password, kdf: kdf, crypto: crypto)
        }
        var prepared: PreparedExport
        do {
            // A detached task does not inherit cancellation. Forward it, so a cancelled export stops
            // at the preparation's next check instead of running on in the background.
            prepared = try await withTaskCancellationHandler {
                try await preparing.value
            } onCancel: {
                preparing.cancel()
            }
        } catch let error as VaultFileExportError {
            logger.error("Vault export failed: \(String(describing: error), privacy: .public)")
            throw error
        }
        defer { prepared.bytes.wipe() }
        // Last gate before the disk, on this actor: the export must still be wanted, and the vault
        // must still be the session whose master password was re-verified. A lock or account switch
        // while the file was prepared leaves nothing behind.
        try Task.checkCancellation()
        guard generation == (await vault.sessionGeneration) else {
            logger.error("Vault export stopped: the vault was locked while the file was prepared")
            throw VaultError.vaultLocked
        }
        do {
            // The disk work runs off the main actor so a large file or a slow, removable destination
            // never freezes the window. Deliberately not interrupted: a lock or cancel that arrives
            // during the write lets this one write, already authorised by the check above, finish,
            // rather than leave a half-written file; its bytes are the ones checked for this session.
            try await Self.write(prepared, to: destination)
        } catch let error as VaultFileExportError {
            logger.error("Vault export failed: \(String(describing: error), privacy: .public)")
            throw error
        }
        var summary = prepared.summary
        summary.skippedOrganizationItems = current.count - personal.count
        summary.skippedUnreadableItems = personal.count - complete.count
        logger.info("Vault exported (\(format == .plainJSON ? "plain" : "protected", privacy: .public), \(summary.exportedItems) items)")
        return summary
    }

    /// The file's bytes, ready to write: ciphertext, or plain JSON when that format was chosen.
    nonisolated struct PreparedExport {
        var bytes: Data
        var summary: VaultExportSummary
        let format: VaultExportFormat
    }

    /// Serializes and, for the protected format, encrypts. Checks for cancellation between the
    /// steps; the KDF itself cannot be interrupted, so the check follows it directly.
    nonisolated static func prepare(items: [VaultItem], folders: [Folder], format: VaultExportFormat,
                                    password: Data?, kdf: KdfParams, crypto: any VaultPassCryptoService) throws -> PreparedExport {
        let (object, summary) = BitwardenExportMapper.export(items: items, folders: folders)
        try Task.checkCancellation()
        var plain: Data
        do {
            plain = try JSONSerialization.data(withJSONObject: object, options: [.prettyPrinted, .sortedKeys])
        } catch {
            throw VaultFileExportError.writeFailed
        }
        switch format {
        case .plainJSON:
            do { try Task.checkCancellation() } catch {
                plain.wipe()
                throw error
            }
            return PreparedExport(bytes: plain, summary: summary, format: format)
        case .passwordProtectedJSON:
            defer { plain.wipe() }
            guard let password, !password.isEmpty else { throw VaultFileExportError.passwordRequired }
            try Task.checkCancellation()
            let sealed: Data
            do {
                sealed = try crypto.sealPasswordProtectedExport(plain, password: password, kdf: kdf)
            } catch {
                throw VaultFileExportError.writeFailed
            }
            try Task.checkCancellation()
            return PreparedExport(bytes: sealed, summary: summary, format: format)
        }
    }

    @concurrent
    nonisolated static func write(_ export: PreparedExport, to destination: URL) async throws {
        let scoped = destination.startAccessingSecurityScopedResource()
        defer { if scoped { destination.stopAccessingSecurityScopedResource() } }
        switch export.format {
        case .passwordProtectedJSON: try writeCiphertext(export.bytes, to: destination)
        case .plainJSON: try writePlaintext(export.bytes, to: destination)
        }
    }

    /// Atomic: a temporary file, then a rename. Safe because the bytes are already encrypted.
    nonisolated private static func writeCiphertext(_ data: Data, to url: URL) throws {
        do {
            try data.write(to: url, options: [.atomic])
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
        } catch {
            throw VaultFileExportError.writeFailed
        }
    }

    /// In place, never through a temporary copy: the file is narrowed to 0600 through its open
    /// descriptor before any plaintext goes in. On failure, only a file this export created or
    /// already emptied is removed; a destination it could not open (a folder, a locked file) is
    /// still the user's and stays as it was.
    nonisolated private static func writePlaintext(_ data: Data, to url: URL) throws {
        let files = FileManager.default
        var created = false
        var truncated = false
        do {
            if !files.fileExists(atPath: url.path) {
                guard files.createFile(atPath: url.path, contents: nil, attributes: [.posixPermissions: 0o600]) else {
                    throw VaultFileExportError.writeFailed
                }
                created = true
            }
            let handle = try FileHandle(forWritingTo: url)
            do {
                guard fchmod(handle.fileDescriptor, 0o600) == 0 else { throw VaultFileExportError.writeFailed }
                try handle.truncate(atOffset: 0)
                truncated = true
                try handle.write(contentsOf: data)
                try handle.synchronize()
                try handle.close()
            } catch {
                // The original error is what the caller needs; closing is best effort on this path.
                try? handle.close()
                throw error
            }
        } catch {
            if created || truncated {
                do { try files.removeItem(at: url) } catch {
                    Logger(subsystem: "com.vaultpass", category: "VaultFileExport")
                        .error("A partly written plain export could not be removed")
                }
            }
            throw VaultFileExportError.writeFailed
        }
    }
}
