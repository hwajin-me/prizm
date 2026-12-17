/// Bitwarden Security Whitepaper, “Send”: per-Send encryption isolates the shared
/// content from vault keys. Only the 16-byte random seed is exported in a URL fragment.
/// The user's key wraps that seed for management from another authenticated client.
///
/// Security goal: Send names, text, file names and file contents leave the device only
/// encrypted with the key derived from the seed (`SendCrypto.deriveKey`, RFC 5869 HKDF).
/// The optional password is sent only as its PBKDF2 hash (`SendCrypto.passwordHash`,
/// RFC 8018). Logs carry counts and outcomes, never names, links or IDs.
///
/// Access rules are never weakened by an edit: every field the server returned that VaultPass
/// does not model (`emails`, `authType`, anything newer) is written back unchanged, and a Send
/// whose rules VaultPass cannot round-trip with certainty is refused for editing
/// (`SendAccessPolicy`). File contents are encrypted and decrypted in chunks between private
/// scratch files (`SendFileStream`); the whole-file MAC is checked before any plaintext exists.
///
/// What is NOT done: the key of an existing Send is never rotated on edit, because that
/// would break links already handed out; Bitwarden clients behave the same way. The owner
/// download is not free: Bitwarden has no owner endpoint for file contents, so it goes
/// through the public access endpoint and counts as one access (see `downloadFile`).
import Foundation
import Security
import os.log

actor TextSendUseCaseImpl: TextSendUseCase {
    /// Bitwarden's file Send limit (500 MB), enforced before reading the file.
    nonisolated static let maximumFileBytes = SendLimits.maximumFileBytes

    private let api: any VaultPassAPIClientProtocol
    private let crypto: any VaultPassCryptoService
    private let webVaultURL: @Sendable () async -> URL?
    private let accessState: VaultAccessState
    private let scratch: TransferScratch
    private let logger = Logger(subsystem: "com.vaultpass", category: "TextSend")

    init(api: any VaultPassAPIClientProtocol, crypto: any VaultPassCryptoService, accessState: VaultAccessState,
         scratch: TransferScratch = .standard,
         webVaultURL: @escaping @Sendable () async -> URL?) {
        self.scratch = scratch
        self.webVaultURL = webVaultURL
        self.api = api
        self.crypto = crypto
        self.accessState = accessState
    }

    // MARK: - List

    func list() async throws -> [TextSend] {
        try await listReport().sends
    }

    func listReport() async throws -> SendList {
        let keys = try await crypto.currentKeys()
        guard let webURL = await webVaultURL() else { throw APIError.baseURLNotSet }
        let raws = try await api.listSends()
        var sends: [TextSend] = []
        var unreadable = 0
        for raw in raws {
            do { sends.append(try map(raw, userKeys: keys, webURL: webURL)) }
            catch { unreadable += 1 }
        }
        if unreadable > 0 { logger.error("Skipped \(unreadable, privacy: .public) unreadable Sends") }
        return SendList(sends: sends, unreadableCount: unreadable)
    }

    // MARK: - Create

    func create(_ draft: TextSendDraft) async throws -> TextSend {
        try await accessState.requireWritable()
        guard draft.validationMessage() == nil else { throw SharingError.invalidSendOptions }
        let session = await crypto.sessionGeneration
        let userKeys = try await crypto.currentKeys()
        guard let webURL = await webVaultURL() else { throw APIError.baseURLNotSet }
        var seed = try Self.makeSeed()
        defer { seed.wipe() }
        var sendKeys = try SendCrypto.deriveKey(seed)
        defer { Self.wipe(&sendKeys) }
        // Encrypt content with derived Send keys; encrypt raw seed with the UserKey.
        // EncString type 2 authenticates ciphertext before decrypting (whitepaper §4).
        let text = try EncString.encrypt(data: Data(draft.text.utf8), keys: sendKeys).toString()
        var request = try baseRequest(draft, type: .text, seed: seed, sendKeys: sendKeys, userKeys: userKeys)
        request.text = .init(text: text, hidden: draft.hideText)
        try await requireSession(session)
        let response = try await api.createSend(request)
        let result = try map(response, userKeys: userKeys, webURL: webURL)
        logger.info("Text Send created")
        return result
    }

    func createFile(_ draft: TextSendDraft, fileURL: URL,
                    progress: (@Sendable (Double) -> Void)?) async throws -> TextSend {
        try await accessState.requireWritable()
        guard draft.validationMessage() == nil else { throw SharingError.invalidSendOptions }
        let size = try fileURL.resourceValues(forKeys: [.fileSizeKey]).fileSize ?? 0
        guard size <= Self.maximumFileBytes else { throw SendError.fileTooLarge(limitBytes: Self.maximumFileBytes) }
        guard size > 0 else { throw SendError.emptyFile }
        // Captured before the keys: a switch in between then fails the first check below.
        let session = await crypto.sessionGeneration
        let userKeys = try await crypto.currentKeys()
        guard let webURL = await webVaultURL() else { throw APIError.baseURLNotSet }
        var seed = try Self.makeSeed()
        defer { seed.wipe() }
        var sendKeys = try SendCrypto.deriveKey(seed)
        defer { Self.wipe(&sendKeys) }

        // Encrypt in chunks into a private scratch file, off this actor; upload from disk.
        let folder = try scratch.makeFolder()
        defer { discard(folder) }
        let blobURL = folder.appendingPathComponent("blob")
        let blobSize = try await SendFileStream.encrypt(fileAt: fileURL, keys: sendKeys, to: blobURL)
        try Task.checkCancellation()

        let fileName = try EncString.encrypt(data: Data(fileURL.lastPathComponent.utf8), keys: sendKeys).toString()
        var request = try baseRequest(draft, type: .file, seed: seed, sendKeys: sendKeys, userKeys: userKeys)
        request.file = .init(fileName: fileName)
        request.fileLength = blobSize
        // Encryption suspended this call; the API client now carries whichever account is
        // active, so the request must still belong to the account whose keys encrypted it.
        try await requireSession(session)
        let upload = try await api.createFileSend(request)
        guard let created = upload.sendResponse, let sendId = created.id else {
            throw APIError.decodingFailed
        }
        do {
            guard let fileId = created.file?.id else { throw APIError.decodingFailed }
            try Task.checkCancellation()
            try await requireSession(session)
            switch upload.fileUploadType {
            case 0:
                try await api.uploadSendFile(sendId: sendId, fileId: fileId, encryptedFileName: fileName,
                                             encryptedFileURL: blobURL, progress: progress)
            case 1:
                guard let signedURL = URL(string: upload.url) else { throw APIError.decodingFailed }
                try await api.uploadAttachmentAzure(signedURL: signedURL, encryptedFileURL: blobURL, progress: progress)
            default:
                throw APIError.decodingFailed
            }
        } catch {
            // The Send was created on the original account; after a lock or switch a delete
            // would go out with another account's credentials. Nothing is rolled back then:
            // the empty Send stays on the original account, which can delete it after unlock.
            guard await isCurrent(session) else {
                logger.error("File Send upload stopped: the vault was locked or the account changed; no rollback")
                throw VaultError.vaultLocked
            }
            // Bitwarden clients roll back a failed file upload by deleting the Send. The
            // rollback runs in its own task so the caller's cancellation does not stop it.
            let api = self.api
            let rolledBack = await Task { () -> Bool in
                do { try await api.deleteSend(id: sendId); return true } catch { return false }
            }.value
            logger.error("File Send upload failed; rollback \(rolledBack ? "succeeded" : "failed", privacy: .public)")
            if Self.isCancellation(error) { throw CancellationError() }
            throw rolledBack ? SendError.uploadFailedRolledBack : SendError.uploadFailedNeedsCleanup
        }
        let result = try map(created, userKeys: userKeys, webURL: webURL)
        logger.info("File Send created")
        return result
    }

    // MARK: - Edit

    func details(id: String) async throws -> SendDetails {
        let userKeys = try await crypto.currentKeys()
        guard let webURL = await webVaultURL() else { throw APIError.baseURLNotSet }
        let raw = try await api.fetchSend(id: id)
        let send = try map(raw, userKeys: userKeys, webURL: webURL)
        guard let encryptedText = raw.text?.text, send.kind == .text else { return SendDetails(send: send, text: nil) }
        var seed = try EncString(string: raw.key).decrypt(keys: userKeys)
        defer { seed.wipe() }
        var keys = try SendCrypto.deriveKey(seed)
        defer { Self.wipe(&keys) }
        return SendDetails(send: send, text: try Self.decryptString(encryptedText, keys: keys))
    }

    func update(id: String, _ draft: TextSendDraft) async throws -> TextSend {
        try await accessState.requireWritable()
        guard draft.validationMessage() == nil else { throw SharingError.invalidSendOptions }
        let session = await crypto.sessionGeneration
        let userKeys = try await crypto.currentKeys()
        guard let webURL = await webVaultURL() else { throw APIError.baseURLNotSet }
        let current = try await api.fetchSend(id: id)
        guard let kind = SendKind(rawValue: current.type) else { throw SendError.wrongKind }
        let policy = SendAccessPolicy.evaluate(current)
        if let reason = policy.blockedReason { throw SendError.editingUnsupported(reason) }
        let changesPassword = !(draft.password ?? "").isEmpty || draft.removePassword
        if case .emails = policy.access, changesPassword { throw SendError.accessLimitedToEmails }
        var seed = try EncString(string: current.key).decrypt(keys: userKeys)
        defer { seed.wipe() }
        var sendKeys = try SendCrypto.deriveKey(seed)
        defer { Self.wipe(&sendKeys) }

        // Rebuild the request instead of echoing the fetched copy: the server's `password`
        // field is its own hash and would become the new password if sent back.
        var request = RawSend(type: current.type,
                              name: try EncString.encrypt(data: Data(draft.name.utf8), keys: sendKeys).toString(),
                              notes: current.notes, key: current.key,
                              deletionDate: SendDates.string(draft.deletionDate),
                              expirationDate: draft.expirationDate.map(SendDates.string),
                              maxAccessCount: draft.maxAccessCount,
                              password: try Self.passwordHash(draft.password, seed: seed),
                              disabled: draft.disabled, hideEmail: current.hideEmail)
        // Access rules and any field VaultPass does not model go back exactly as received.
        request.extraFields = current.extraFields.filter { !RawSend.responseOnlyFields.contains($0.key) }
        if request.password != nil, request.extraFields["authType"] == .int(SendAccessPolicy.AuthType.none) {
            // A new password on a Send the server marks as open: keep the two consistent.
            request.extraFields["authType"] = .int(SendAccessPolicy.AuthType.password)
        }
        switch kind {
        case .text:
            let text = try EncString.encrypt(data: Data(draft.text.utf8), keys: sendKeys).toString()
            request.text = .init(text: text, hidden: draft.hideText)
        case .file:
            guard let file = current.file else { throw SendError.wrongKind }
            request.file = .init(fileName: file.fileName)
        }
        try await requireSession(session)
        var response = try await api.updateSend(id: id, request)
        if draft.removePassword, request.password == nil, current.password != nil {
            try await requireSession(session)
            response = try await api.removeSendPassword(id: id)
        }
        let result = try map(response, userKeys: userKeys, webURL: webURL)
        logger.info("Send updated")
        return result
    }

    // MARK: - Delete

    func delete(id: String) async throws {
        try await accessState.requireWritable()
        _ = try await crypto.currentKeys()
        try await api.deleteSend(id: id)
        logger.info("Send deleted")
    }

    // MARK: - Download

    /// Bitwarden offers the owner no download that skips the access count: the server's
    /// `SendsController` serves file contents only through the anonymous
    /// `POST /api/sends/{accessId}/access/file/{fileId}` (and its token-based successor),
    /// both of which increment `accessCount`; Vaultwarden's `post_access_file` does the same.
    /// So this counts as one access, and the last one is used only with explicit consent.
    func downloadFile(id: String, password: String?, consent: SendDownloadConsent,
                      progress: (@Sendable (Double) -> Void)?) async throws -> (fileName: String, file: DecryptedFile) {
        let userKeys = try await crypto.currentKeys()
        let raw = try await api.fetchSend(id: id)
        guard raw.type == SendKind.file.rawValue, let file = raw.file, let fileId = file.id,
              let accessId = raw.accessId else { throw SendError.wrongKind }
        // Decide on the server's current counts, not the possibly stale list values.
        if let limit = raw.maxAccessCount {
            let remaining = max(0, limit - (raw.accessCount ?? 0))
            if remaining == 0 { throw SendError.noAccessesLeft }
            if remaining == 1, consent.remainingAccesses != 1 { throw SendError.lastAccessNeedsConfirmation }
        }
        var seed = try EncString(string: raw.key).decrypt(keys: userKeys)
        defer { seed.wipe() }
        var sendKeys = try SendCrypto.deriveKey(seed)
        defer { Self.wipe(&sendKeys) }
        var hash: String?
        if raw.password != nil {
            guard let password, !password.isEmpty else { throw SendError.passwordRequired }
            hash = try SendCrypto.passwordHash(password, seed: seed)
        }
        let name = Self.safeFileName(try Self.decryptString(file.fileName, keys: sendKeys))
        let url: URL
        do {
            url = try await api.sendFileDownloadURL(accessId: accessId, fileId: fileId, passwordHash: hash)
        } catch APIError.httpError(let code, _) where hash != nil && (code == 400 || code == 401) {
            throw SendError.passwordRequired
        }
        let encryptedFolder = try scratch.makeFolder()
        defer { discard(encryptedFolder) }
        let blobURL = encryptedFolder.appendingPathComponent("blob")
        try await api.downloadBlob(from: url, to: blobURL, progress: progress)
        try Task.checkCancellation()

        let plainFolder = try scratch.makeFolder()
        let destination = plainFolder.appendingPathComponent("plaintext")
        do {
            let count = try await SendFileStream.decrypt(fileAt: blobURL, keys: sendKeys, to: destination)
            try Task.checkCancellation()
            logger.info("File Send downloaded")
            return (name, DecryptedFile(url: destination, byteCount: count))
        } catch {
            discard(plainFolder)
            throw error
        }
    }

    // MARK: - Mapping

    // MARK: - Session binding

    /// - Security goal: a Send encrypted with one account's keys is only ever sent with that
    ///   account's credentials. Encryption and uploads suspend; meanwhile the user can lock
    ///   or switch accounts, and the shared API client then authenticates as the new account.
    ///   The crypto session generation changes on every lock and unlock, so an unchanged
    ///   generation means the same unlocked account as when the operation began.
    /// - Not done: a request already in flight when the switch happens is not recalled; the
    ///   check runs immediately before each request, which is the last point it can run.
    private func requireSession(_ session: UInt64) async throws {
        guard await isCurrent(session) else {
            logger.error("Send operation stopped: the vault was locked or the account changed")
            throw VaultError.vaultLocked
        }
    }

    private func isCurrent(_ session: UInt64) async -> Bool {
        // Every lock and every unlock advances the generation, so equality alone rules out
        // a lock, a switch, or a lock followed by unlocking the same account again.
        await crypto.sessionGeneration == session
    }

    private func map(_ raw: RawSend, userKeys: CryptoKeys, webURL: URL) throws -> TextSend {
        guard let id = raw.id, let accessId = raw.accessId,
              let kind = SendKind(rawValue: raw.type) else { throw SharingError.invalidSendKey }
        var seed = try EncString(string: raw.key).decrypt(keys: userKeys)
        defer { seed.wipe() }
        var keys = try SendCrypto.deriveKey(seed)
        defer { Self.wipe(&keys) }
        let name = try Self.decryptString(raw.name, keys: keys)
        var send = TextSend(id: id, name: name,
                            link: try SendCrypto.link(webVaultURL: webURL, accessId: accessId, key: seed))
        send.kind = kind
        if kind == .file {
            guard let file = raw.file else { throw SharingError.invalidSendKey }
            send.fileName = try Self.decryptString(file.fileName, keys: keys)
            send.fileSize = file.sizeName ?? file.size.flatMap(Int64.init).map {
                ByteCountFormatter.string(fromByteCount: $0, countStyle: .file)
            }
        }
        send.deletionDate = SendDates.date(raw.deletionDate)
        send.expirationDate = SendDates.date(raw.expirationDate)
        send.maxAccessCount = raw.maxAccessCount
        send.accessCount = raw.accessCount ?? 0
        send.hasPassword = raw.password != nil
        send.disabled = raw.disabled ?? false
        send.hideText = raw.text?.hidden ?? false
        let policy = SendAccessPolicy.evaluate(raw)
        send.access = policy.access
        send.editBlockedReason = policy.blockedReason
        return send
    }

    /// Fields shared by text and file creation requests.
    private func baseRequest(_ draft: TextSendDraft, type: SendKind, seed: Data, sendKeys: CryptoKeys,
                             userKeys: CryptoKeys) throws -> RawSend {
        RawSend(type: type.rawValue,
                name: try EncString.encrypt(data: Data(draft.name.utf8), keys: sendKeys).toString(),
                key: try EncString.encrypt(data: seed, keys: userKeys).toString(),
                deletionDate: SendDates.string(draft.deletionDate),
                expirationDate: draft.expirationDate.map(SendDates.string),
                maxAccessCount: draft.maxAccessCount,
                password: try Self.passwordHash(draft.password, seed: seed),
                disabled: draft.disabled)
    }

    // MARK: - Helpers

    /// CSPRNG seed: 128-bit entropy, as required by Bitwarden Send interoperability.
    nonisolated private static func makeSeed() throws -> Data {
        var seed = Data(count: 16)
        let status = seed.withUnsafeMutableBytes {
            SecRandomCopyBytes(kSecRandomDefault, $0.count, $0.baseAddress!)
        }
        guard status == errSecSuccess else { throw EncStringError.encryptionFailed }
        return seed
    }

    nonisolated private static func passwordHash(_ password: String?, seed: Data) throws -> String? {
        guard let password, !password.isEmpty else { return nil }
        return try SendCrypto.passwordHash(password, seed: seed)
    }

    nonisolated private static func decryptString(_ encrypted: String, keys: CryptoKeys) throws -> String {
        var bytes = try EncString(string: encrypted).decrypt(keys: keys)
        defer { bytes.wipe() }
        guard let value = String(data: bytes, encoding: .utf8) else { throw SharingError.invalidSendKey }
        return value
    }

    nonisolated private static func wipe(_ keys: inout CryptoKeys) {
        keys.encryptionKey.wipe()
        keys.macKey.wipe()
    }

    /// A decrypted name comes from whoever created the Send; keep only the last path component.
    nonisolated private static func safeFileName(_ name: String) -> String {
        let last = (name as NSString).lastPathComponent
            .replacingOccurrences(of: ":", with: "-")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return last.isEmpty || last == "." || last == ".." ? "Send file" : last
    }

    /// Removes a scratch folder. It holds ciphertext, or an output file `EncryptedFileStream`
    /// already shredded on failure, so a plain delete suffices. A failure is logged and the
    /// folder is purged again on lock, quit and launch.
    private nonisolated func discard(_ folder: URL) {
        do { try FileManager.default.removeItem(at: folder) }
        catch { logger.error("Send scratch folder could not be removed") }
    }

    nonisolated private static func isCancellation(_ error: Error) -> Bool {
        if error is CancellationError { return true }
        if let urlError = error as? URLError, urlError.code == .cancelled { return true }
        return Task.isCancelled
    }
}

// MARK: - Access rules

/// Decides whether VaultPass can edit a Send without changing who may open it.
///
/// - Security goal: an edit must never weaken access. The server may treat a missing or
///   empty `emails`/`authType` as "remove the restriction", so the request echoes them
///   exactly; anything VaultPass cannot interpret makes the Send read-only for editing instead.
/// - `authType` values follow Bitwarden server `AuthType` (src/Core/Tools/Enums/AuthType.cs):
///   Email = 0, Password = 1, None = 2. `emails` is a comma-separated string in that API;
///   a JSON array of strings is accepted as well and echoed in its original shape.
/// - What is NOT done: VaultPass never adds, changes or removes email restrictions, and never
///   edits a Send that has any non-null field it does not know.
nonisolated enum SendAccessPolicy {
    nonisolated enum AuthType {
        static let email: Int64 = 0
        static let password: Int64 = 1
        static let none: Int64 = 2
    }

    nonisolated struct Outcome: Equatable {
        let access: SendAccess
        /// Nil when editing is safe.
        let blockedReason: String?
    }

    /// Server fields VaultPass understands besides the modelled ones.
    static let accessFields: Set<String> = ["emails", "authType"]

    static let unknownRuleMessage = "This Send uses access settings VaultPass cannot keep unchanged, so it cannot be edited here. Edit it in the Bitwarden web vault or app. You can still copy its link or delete it."

    static func evaluate(_ raw: RawSend) -> Outcome {
        let hasPassword = raw.password != nil
        var emails: [String] = []
        var readable = true
        switch raw.extraFields["emails"] {
        case nil, .null?:
            break
        case .string(let list)?:
            emails = list.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        case .array(let items)?:
            for item in items {
                if case .string(let email) = item, !email.trimmingCharacters(in: .whitespaces).isEmpty {
                    emails.append(email.trimmingCharacters(in: .whitespaces))
                } else {
                    readable = false
                }
            }
        default:
            readable = false
        }
        let access: SendAccess = !emails.isEmpty ? .emails(emails) : (hasPassword ? .password : .anyone)
        let blocked = Outcome(access: access, blockedReason: unknownRuleMessage)
        guard readable else { return blocked }
        let unknown = raw.extraFields.filter { key, value in
            !accessFields.contains(key) && !RawSend.responseOnlyFields.contains(key) && !value.isNull
        }
        guard unknown.isEmpty else { return blocked }
        if !emails.isEmpty && hasPassword { return blocked }

        switch raw.extraFields["authType"] {
        case nil, .null?:
            return Outcome(access: access, blockedReason: nil)
        case .int(let type)?:
            let consistent = switch type {
            case AuthType.email: !emails.isEmpty
            case AuthType.password: emails.isEmpty && hasPassword
            case AuthType.none: emails.isEmpty && !hasPassword
            default: false
            }
            return consistent ? Outcome(access: access, blockedReason: nil) : blocked
        default:
            return blocked
        }
    }
}
