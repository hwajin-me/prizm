import Foundation
import Synchronization
import os.log

// MARK: - Protocol

/// Bitwarden REST API client for auth and vault sync operations.
///
/// All requests include the `X-Client-Version` and `Bitwarden-Client-Version` headers.
/// The identity token request additionally sends `client_id` and `deviceType` as form parameters.
/// Reference: https://contributing.bitwarden.com/architecture/adr/integration-identifiers/
/// Missing or invalid headers result in `400 Bad Request` / `403 Forbidden` from the server.
///
/// Implemented as an `actor` to serialise the mutable `baseURL` and `accessToken` state.
protocol PrizmAPIClientProtocol: Actor {
    /// Organizations whose key changed since it was pinned, and the items in them; writes
    /// into them are refused (personal folder and favorite flags excepted).
    func setUntrustedOrganizations(_ ids: Set<String>, cipherIDs: Set<String>)

    /// The base URL configured by `AuthRepositoryImpl` after the user enters their server address.
    var baseURL: URL? { get }

    /// Stores the base URL; sets up derived endpoint URLs.
    func setBaseURL(_ url: URL)

    /// Stores the access token used for subsequent authenticated requests.
    func setAccessToken(_ token: String)

    /// Clears the in-memory access token.
    ///
    /// - Security goal: removes the bearer token from memory on sign-out so it cannot
    ///   be read from a heap dump after the session ends (Constitution §III).
    func clearAccessToken()

    /// POST `/accounts/prelogin` — returns KDF parameters for the given email.
    /// Used to derive the master key before posting credentials to `/connect/token`.
    ///
    /// No authentication required; sends only the email address.
    func preLogin(email: String) async throws -> PreLoginResponse

    /// POST `/connect/token` — exchanges a hashed password (or TOTP code) for tokens.
    ///
    /// The request is `application/x-www-form-urlencoded` as required by the OAuth2 spec.
    /// On a 2FA challenge the server returns HTTP 400 with `TwoFactorProviders` in the body;
    /// the caller should inspect `TokenResponse.twoFactorProviders` and handle accordingly.
    ///
    /// - Parameters:
    ///   - email:              The user's email address.
    ///   - passwordHash:       Base64-encoded server authentication hash (from `makeServerHash`).
    ///   - deviceIdentifier:   UUID uniquely identifying this installation (persisted in Keychain).
    ///   - twoFactorToken:     TOTP code from the authenticator app, if completing a 2FA challenge.
    ///   - twoFactorProvider:  Numeric 2FA provider identifier (0 = authenticatorApp).
    ///   - twoFactorRemember:  When true, requests a `TwoFactorToken` cookie for future logins.
    func identityToken(
        email:              String,
        passwordHash:       String,
        deviceIdentifier:   String,
        twoFactorToken:     String?,
        twoFactorProvider:  Int?,
        twoFactorRemember:  Bool
    ) async throws -> TokenResponse

    /// GET `/sync?excludeDomains=true` — returns the full encrypted vault.
    ///
    /// Requires a valid `Authorization: Bearer <accessToken>` header.
    /// Throws `SyncError.unauthorized` on HTTP 401.
    func fetchSync() async throws -> SyncResponse

    /// POST `/identity/connect/token` with `grant_type=refresh_token` — exchanges a refresh token
    /// for a new access token. Updates the stored access token on success.
    ///
    /// - Returns: A tuple of (newAccessToken, newRefreshToken). The refresh token may be nil
    ///   if the server does not rotate it.
    func refreshAccessToken(refreshToken: String) async throws -> (accessToken: String, refreshToken: String?)

    /// PUT `/api/ciphers/{id}` — updates an existing cipher with re-encrypted field values.
    ///
    /// Requires a valid `Authorization: Bearer <accessToken>` header.
    /// The request body is a JSON-encoded `RawCipher` with all sensitive fields re-encrypted
    /// as EncStrings (type-2 AES-256-CBC + HMAC-SHA256).
    /// On success the server returns the updated cipher, which is decoded back into `RawCipher`.
    ///
    /// Reference: Bitwarden Server API PUT /api/ciphers/{id}
    func updateCipher(id: String, cipher: RawCipher) async throws -> RawCipher
    func fetchCipher(id: String) async throws -> RawCipher

    /// PUT `/api/ciphers/{id}/collections` — updates the collection membership of an org cipher.
    ///
    /// `PUT /api/ciphers/{id}` does not change collection assignments — this endpoint must be
    /// called separately whenever `collectionIds` changes. Passing an empty array moves the
    /// item to the org's Default collection.
    ///
    /// Reference: Bitwarden Server API PUT /api/ciphers/{id}/collections
    func updateCipherCollections(id: String, collectionIds: [String]) async throws

    /// PUT `/api/ciphers/{id}/delete` — soft-deletes a cipher by moving it to Trash.
    ///
    /// Sets `deletedDate` on the server. The item remains in the user's vault data and
    /// can be restored. Bitwarden cloud auto-purges trashed items after 30 days server-side;
    /// self-hosted Vaultwarden only auto-purges if `TRASH_AUTO_DELETE_DAYS` is configured.
    ///
    /// Note: `DELETE /api/ciphers/{id}` is the *permanent* delete endpoint — do NOT use it
    /// for soft-delete. The soft-delete endpoint is `PUT /api/ciphers/{id}/delete`.
    ///
    /// Reference: Bitwarden Server API PUT /api/ciphers/{id}/delete
    func softDeleteCipher(id: String) async throws

    /// DELETE `/api/ciphers/{id}` — permanently deletes a cipher.
    ///
    /// **Irreversible.** Removes the cipher from the server entirely.
    /// Used only when deleting an item that is already in Trash.
    ///
    /// Reference: Bitwarden Server API DELETE /api/ciphers/{id}
    func permanentDeleteCipher(id: String) async throws

    /// PUT `/api/ciphers/{id}/restore` — restores a trashed cipher to the active vault.
    ///
    /// Clears `deletedDate` on the server. The item becomes visible in the active vault again.
    ///
    /// Reference: Bitwarden Server API PUT /api/ciphers/{id}/restore
    func restoreCipher(id: String) async throws

    /// POST `/api/ciphers` — creates a new cipher with encrypted field values.
    ///
    /// Requires a valid `Authorization: Bearer <accessToken>` header.
    /// The request body is a JSON-encoded `RawCipher`. The server assigns the ID and timestamps.
    /// On success the server returns the created cipher, decoded back into `RawCipher`.
    func createCipher(cipher: RawCipher) async throws -> RawCipher

    /// POST `/api/ciphers/create` — creates an org-scoped cipher.
    ///
    /// Used for items belonging to an organization (when `cipher.organizationId != nil`).
    /// The body must include `collectionIds[]` so the server assigns the item to the
    /// specified collections.
    ///
    /// Reference: Bitwarden Server API POST /api/ciphers/create
    func createOrgCipher(cipher: RawCipher) async throws -> RawCipher

    func shareCipher(id: String, cipher: RawCipher, collectionIds: [String]) async throws -> RawCipher
    func listSends() async throws -> [RawSend]
    func createSend(_ send: RawSend) async throws -> RawSend
    func deleteSend(id: String) async throws

    // MARK: - Send endpoints (Bitwarden Server SendsController)

    /// GET `/api/sends/{id}` — the owner's current copy, used before editing.
    func fetchSend(id: String) async throws -> RawSend
    /// PUT `/api/sends/{id}` — edits name, text, dates, limits and flags. A nil `password`
    /// keeps the existing one; removal uses `removeSendPassword(id:)`.
    func updateSend(id: String, _ send: RawSend) async throws -> RawSend
    /// PUT `/api/sends/{id}/remove-password`.
    func removeSendPassword(id: String) async throws -> RawSend
    /// POST `/api/sends/file/v2` — registers a file Send and returns where to upload its blob.
    func createFileSend(_ send: RawSend) async throws -> SendFileUploadResponse
    /// POST `/api/sends/{id}/file/{fileId}` — direct (fileUploadType 0) multipart upload.
    func uploadSendFile(sendId: String, fileId: String, encryptedFileName: String,
                        encryptedBlob: Data, progress: (@Sendable (Double) -> Void)?) async throws
    /// POST `/api/sends/{accessId}/access/file/{fileId}` — anonymous access endpoint that returns a
    /// signed download URL. The server counts this as one access of the Send.
    func sendFileDownloadURL(accessId: String, fileId: String, passwordHash: String?) async throws -> URL

    // MARK: - Attachment endpoints

    /// POST `/api/ciphers/{cipherId}/attachment/v2` — creates attachment metadata on the server.
    ///
    /// Returns the attachment ID, a signed upload URL (or Bitwarden-hosted URL for fileUploadType 0),
    /// and the file upload type (0 = Bitwarden-hosted, 1 = Azure blob storage).
    ///
    /// Reference: Bitwarden Server API POST /api/ciphers/{id}/attachment/v2
    func createAttachmentMetadata(cipherId: String, body: AttachmentMetadataRequest) async throws -> AttachmentMetadataResponse

    /// POST `/api/ciphers/{cipherId}/attachment/{attachmentId}` — uploads a file blob via multipart.
    ///
    /// Used when `fileUploadType == 0` (Bitwarden-hosted storage).
    /// The encrypted blob is sent as the `data` field of a multipart/form-data body.
    /// `progress` receives the sent fraction (0...1) from URLSession; it may be called off the main actor.
    func uploadAttachmentBitwardenHosted(cipherId: String, attachmentId: String, encryptedBlob: Data,
                                         progress: (@Sendable (Double) -> Void)?) async throws

    /// PUT `<signedURL>` with `x-ms-blob-type: BlockBlob` — uploads to Azure Blob Storage.
    ///
    /// Used when `fileUploadType == 1` (Azure). The signed URL is provided by the v2 metadata response.
    /// The request body is the raw encrypted blob with the Azure-required header.
    /// Also used for file Sends stored in Azure.
    func uploadAttachmentAzure(signedURL: URL, encryptedBlob: Data,
                               progress: (@Sendable (Double) -> Void)?) async throws

    /// GET `/api/ciphers/{cipherId}/attachment/{attachmentId}` — fetches a fresh signed download URL.
    ///
    /// Returns an `AttachmentDownloadResponse` containing the signed URL valid for a limited time.
    /// Called when `Attachment.url` is nil or returns HTTP 403.
    func fetchAttachmentDownloadURL(cipherId: String, attachmentId: String) async throws -> AttachmentDownloadResponse

    /// DELETE `/api/ciphers/{cipherId}/attachment/{attachmentId}` — deletes an attachment.
    func deleteAttachment(cipherId: String, attachmentId: String) async throws

    /// GET `<signedURL>` — downloads the raw encrypted blob from a signed URL.
    ///
    /// Used by `AttachmentRepositoryImpl` to fetch attachment blobs. Routed through the
    /// API client (rather than `URLSession.shared`) so tests can mock the download path
    /// and the shared session configuration (timeouts, etc.) is applied.
    func downloadBlob(from url: URL, progress: (@Sendable (Double) -> Void)?) async throws -> Data

    // MARK: - File-based transfers
    //
    // Large blobs move between disk and network without being held in memory. The encrypted
    // file is created by `EncryptedFileStream` in a private scratch folder.

    /// Like `uploadAttachmentBitwardenHosted(…encryptedBlob:…)`, streaming the multipart body from disk.
    func uploadAttachmentBitwardenHosted(cipherId: String, attachmentId: String, encryptedFileURL: URL,
                                         progress: (@Sendable (Double) -> Void)?) async throws
    /// Like `uploadAttachmentAzure(…encryptedBlob:…)`, uploading straight from the file.
    func uploadAttachmentAzure(signedURL: URL, encryptedFileURL: URL,
                               progress: (@Sendable (Double) -> Void)?) async throws
    /// Like `uploadSendFile(…encryptedBlob:…)`, streaming the multipart body from disk.
    func uploadSendFile(sendId: String, fileId: String, encryptedFileName: String,
                        encryptedFileURL: URL, progress: (@Sendable (Double) -> Void)?) async throws
    /// Downloads a blob into `destination`, which must not exist yet. The file is created 0600.
    func downloadBlob(from url: URL, to destination: URL,
                      progress: (@Sendable (Double) -> Void)?) async throws
    /// Like `downloadBlob(from:to:progress:)`, refusing a body larger than the size the
    /// server announced in the item (`expectedBytes`) plus encryption overhead.
    func downloadBlob(from url: URL, to destination: URL, expectedBytes: Int?,
                      progress: (@Sendable (Double) -> Void)?) async throws

    // MARK: - Folder CRUD

    /// POST `/api/folders` — creates a new folder with an encrypted name.
    func createFolder(encryptedName: String) async throws -> RawFolder

    /// PUT `/api/folders/{id}` — renames a folder with an encrypted name.
    func updateFolder(id: String, encryptedName: String) async throws -> RawFolder

    /// DELETE `/api/folders/{id}` — permanently deletes a folder.
    /// Items in the folder are unfoldered, not deleted.
    func deleteFolder(id: String) async throws

    // MARK: - Cipher partial / move

    /// PUT `/ciphers/{id}/partial` — updates folderId and favorite without re-encrypting.
    func updateCipherPartial(id: String, folderId: String?, favorite: Bool) async throws

    /// PUT `/ciphers/move` — bulk-moves ciphers to a folder.
    func moveCiphersToFolder(ids: [String], folderId: String?) async throws

    // MARK: - Collection CRUD

    /// POST `/api/organizations/{orgId}/collections` — creates a new collection.
    ///
    /// - Parameters:
    ///   - organizationId: The org the collection belongs to.
    ///   - encryptedName: The collection name encrypted with the org's symmetric key.
    func createCollection(organizationId: String, encryptedName: String) async throws -> RawCollection

    /// PUT `/api/organizations/{orgId}/collections/{id}` — renames an existing collection.
    func renameCollection(id: String, organizationId: String, encryptedName: String) async throws -> RawCollection

    /// DELETE `/api/organizations/{orgId}/collections/{id}` — deletes a collection.
    func deleteCollection(id: String, organizationId: String) async throws

}

// MARK: - Wire Models

/// Response from POST `/accounts/prelogin`.
///
/// Contains the KDF parameters needed to derive the master key locally.
/// `kdfMemory` and `kdfParallelism` are only present when `kdf == 1` (Argon2id).
nonisolated struct PreLoginResponse: Codable {
    let kdf:            Int
    let kdfIterations:  Int
    let kdfMemory:      Int?
    let kdfParallelism: Int?

    var kdfParams: KdfParams {
        KdfParams(
            type:        kdf == 1 ? .argon2id : .pbkdf2,
            iterations:  kdfIterations,
            memory:      kdfMemory,
            parallelism: kdfParallelism
        )
    }

    // Vaultwarden/Bitwarden returns camelCase keys matching the property names,
    // so no custom CodingKeys needed — synthesized conformance handles it.
}

/// Response from POST `/connect/token`.
///
/// On success, contains access + refresh tokens and the encrypted vault key.
/// On a 2FA challenge, `twoFactorProviders` is non-nil and `accessToken` will be empty/absent.
nonisolated struct TokenResponse: Codable {
    let accessToken:        String
    let refreshToken:       String?
    let tokenType:          String
    let expiresIn:          Int
    /// The encrypted user key (EncString). Present on success; used to initialize vault crypto.
    let key:                String?
    /// The encrypted RSA private key (EncString). Used for org cipher decryption (not v1).
    let privateKey:         String?
    let kdf:                Int?
    let kdfIterations:      Int?
    let kdfMemory:          Int?
    let kdfParallelism:     Int?
    /// Device remember token returned when `twoFactorRemember == true`.
    let twoFactorToken:     String?
    /// Non-nil when the server requires 2FA; lists available provider type numbers.
    let twoFactorProviders: [Int]?
    let userId:             String?
    let email:              String?
    let name:               String?

    enum CodingKeys: String, CodingKey {
        case accessToken        = "access_token"
        case refreshToken       = "refresh_token"
        case tokenType          = "token_type"
        case expiresIn          = "expires_in"
        case key                = "Key"
        case privateKey         = "PrivateKey"
        case kdf                = "Kdf"
        case kdfIterations      = "KdfIterations"
        case kdfMemory          = "KdfMemory"
        case kdfParallelism     = "KdfParallelism"
        case twoFactorToken     = "TwoFactorToken"
        case twoFactorProviders = "TwoFactorProviders"
        case userId             = "UserId"
        case email              = "Email"
        case name               = "Name"
    }
}

// MARK: - Identity Token Semantic Errors

/// Semantic errors from the `/connect/token` endpoint, distinct from raw transport errors.
///
/// The Bitwarden identity service returns HTTP 400 for both wrong passwords and 2FA challenges;
/// `IdentityTokenError` models the meaningful distinctions so the repository layer can act on them.
nonisolated enum IdentityTokenError: Error, Equatable {
    /// The server requires two-factor authentication before issuing a token.
    /// `providers` is the list of available 2FA type numbers (0 = authenticatorApp, etc.).
    case twoFactorRequired(providers: [Int])
    /// The submitted TOTP code (or remember-device token) was rejected by the server.
    case twoFactorCodeInvalid
    /// Email or password is incorrect (HTTP 400 `invalid_grant` without 2FA challenge).
    case invalidCredentials
}

// MARK: - Errors

/// Errors thrown by `PrizmAPIClientImpl` at the transport layer.
///
/// Higher-level semantic errors (e.g. `.invalidCredentials`, `.unauthorized`) are mapped
/// by the repository layer (`AuthRepositoryImpl`, `SyncRepositoryImpl`) from these raw codes.
nonisolated enum APIError: Error, Equatable {
    /// The HTTP response status code indicates failure.
    case httpError(statusCode: Int, body: String)
    /// The response body could not be decoded into the expected type.
    case decodingFailed
    /// `setBaseURL` was never called before making a request.
    case baseURLNotSet
    /// The response body passed the byte limit for its endpoint and was discarded.
    case responseTooLarge
    /// The server redirected to another host or to plain HTTP; the request was stopped.
    case untrustedRedirect
    /// The organization's key changed since it was pinned; writes into it are paused.
    case organizationKeyChanged
    /// A request was about to leave over plain HTTP.
    case insecureConnection
}

extension APIError: LocalizedError {
    var errorDescription: String? {
        switch self {
        case .httpError(let statusCode, let body):
            return body.isEmpty ? "Server error \(statusCode)." : "Server error \(statusCode): \(body)"
        case .decodingFailed:
            return "The server response could not be read. Please try again."
        case .baseURLNotSet:
            return "No server URL is configured."
        case .responseTooLarge:
            return "The server sent more data than expected. The response was discarded."
        case .untrustedRedirect:
            return "The server redirected Prizm to another address. The request was stopped so your sign-in token stays with your server."
        case .organizationKeyChanged:
            return "This organization's encryption key changed since Prizm last used it. Saving into it is paused until you confirm the new key."
        case .insecureConnection:
            return "Prizm only connects to your server over HTTPS."
        }
    }
}

// MARK: - Attachment wire models

/// Request body for POST `/api/ciphers/{id}/attachment/v2`.
///
/// `fileName` is an EncString (encrypted). `key` is the per-attachment key wrapped as
/// an EncString. Both are produced by `AttachmentRepositoryImpl` before sending.
///
/// Reference: Bitwarden Server API POST /api/ciphers/{id}/attachment/v2
nonisolated struct AttachmentMetadataRequest: Encodable {
    let fileName:     String    // EncString
    let key:          String    // EncString — per-attachment key wrapped with cipher key
    let fileSize:     Int
    let adminRequest: Bool      // always false for personal vault

    // Server expects camelCase — synthesized Encodable matches.
}

/// Response from POST `/api/ciphers/{id}/attachment/v2`.
///
/// `fileUploadType`: 0 = Bitwarden-hosted (POST to API), 1 = Azure (PUT to signed URL).
/// `url` is the signed upload destination (Azure) or the API upload endpoint (Bitwarden-hosted).
/// `attachmentId` is the server-assigned ID for the new attachment.
nonisolated struct AttachmentMetadataResponse: Decodable {
    let attachmentId:   String
    let url:            String
    let fileUploadType: Int
}

/// Response from GET `/api/ciphers/{id}/attachment/{attachmentId}`.
///
/// Contains a fresh signed download URL for the encrypted blob.
nonisolated struct AttachmentDownloadResponse: Decodable {
    let url: String
}

/// Test doubles and clients without organization pinning need no bookkeeping.
extension PrizmAPIClientProtocol {
    func setUntrustedOrganizations(_ ids: Set<String>, cipherIDs: Set<String>) {}
    func downloadBlob(from url: URL, to destination: URL, expectedBytes: Int?,
                      progress: (@Sendable (Double) -> Void)?) async throws {
        try await downloadBlob(from: url, to: destination, progress: progress)
    }
}

// MARK: - Implementation

/// URLSession-backed Bitwarden API client.
///
/// All requests include the required Bitwarden client identification headers:
/// - `X-Client-Version: "2024.12.0"` (version string, required by upstream Bitwarden)
/// - `Bitwarden-Client-Version: "2024.12.0"` (>= 2024.12.0 required for SSH key support on Vaultwarden)
///
/// The identity token request additionally sends these as form body parameters:
/// - `client_id: "desktop"`   (registered client identifier)
/// - `deviceType: "7"`        (7 = macOS desktop, per Bitwarden DeviceType enum)
///
/// Header requirements: https://contributing.bitwarden.com/architecture/adr/integration-identifiers/
/// DeviceType enum values: https://github.com/bitwarden/server/blob/main/src/Core/Enums/DeviceType.cs
/// Per-endpoint response byte limits. Bodies are streamed and abandoned past the limit, so
/// a hostile server cannot exhaust memory.
nonisolated enum ResponseLimit {
    /// The whole vault: generous for 5,000+ items with long notes.
    static let sync = 256 * 1024 * 1024
    /// Every other JSON endpoint (one cipher, folder, send list, token).
    static let standard = 16 * 1024 * 1024
    /// Error bodies are shown to the user; longer text is cut.
    static let errorText = 1_000
    /// Attachments and Send files, whatever their announced size.
    static let download = 1024 * 1024 * 1024
    /// Over the announced plaintext size: IV, padding and MAC (64 bytes), with room for
    /// servers that report a rounded size.
    static let downloadMargin = 1024 * 1024

    static func download(expected: Int?) -> Int {
        guard let expected, expected >= 0 else { return download }
        return min(download, expected + downloadMargin)
    }
}

actor PrizmAPIClientImpl: PrizmAPIClientProtocol {

    // MARK: - Private state

    private(set) var baseURL: URL?
    private var accessToken: String?
    /// Changes on lock, sign-out and server change, so a request from an ended session is
    /// neither refreshed nor repeated.
    private var sessionEpoch: UInt64 = 0
    private var refreshAuthorization: (@Sendable (_ rejectedToken: String) async throws -> Void)?
    private var onSessionExpired: (@MainActor @Sendable () -> Void)?
    private var reportedExpiryEpoch: UInt64?
    private var untrustedOrganizations: Set<String> = []
    private var untrustedCiphers: Set<String> = []
    /// Signed upload URL → item, so a blob upload is checked like its metadata request.
    private var uploadOwners: [String: String] = [:]

    private let session:   URLSession
    private let logger:    Logger = Logger(
        subsystem: "com.prizm",
        category:  "PrizmAPIClient"
    )

    // MARK: - Bitwarden client identification headers
    // These are mandatory on every request to the Bitwarden identity + API services.
    // deviceType 7 = macOS desktop per the Bitwarden DeviceType enum:
    // https://github.com/bitwarden/server/blob/main/src/Core/Enums/DeviceType.cs
    private enum ClientHeaders {
        static let clientId      = "desktop"
        // Vaultwarden gates SSH key ciphers (type 5) behind >= 2024.12.0.
        static let clientVersion = "2024.12.0"
        static let deviceType    = "7"
        static let userAgent     = "Prizm/2024.12.0"
    }

    // MARK: - Init

    /// Folder for multipart bodies built from encrypted files; tests pass their own.
    private let scratch: TransferScratch

    init(session: URLSession = .shared, scratch: TransferScratch = .standard) {
        self.session = session
        self.scratch = scratch
    }

    // MARK: - Configuration

    func setBaseURL(_ url: URL) {
        // A rejected request for the old server must never be repeated with a newer token.
        if baseURL != url { sessionEpoch &+= 1 }
        baseURL = url
    }

    func setAccessToken(_ token: String) {
        accessToken = token
    }

    func clearAccessToken() {
        sessionEpoch &+= 1
        accessToken = nil
        untrustedOrganizations = []
        untrustedCiphers = []
        uploadOwners = [:]
    }

    /// Installs the one token refresh used by every authenticated request. It must share a
    /// refresh between concurrent callers, persist rotated tokens and throw
    /// `SyncError.unauthorized` only for a rejected refresh token.
    func setAuthorizationRefresher(_ refresher: @escaping @Sendable (_ rejectedToken: String) async throws -> Void) {
        refreshAuthorization = refresher
    }

    /// Called once per session when the refresh token is rejected outside a sync. Sync callers
    /// receive `SyncError.unauthorized` and end the session themselves.
    func setSessionExpiredHandler(_ handler: @escaping @MainActor @Sendable () -> Void) {
        onSessionExpired = handler
    }

    func setUntrustedOrganizations(_ ids: Set<String>, cipherIDs: Set<String>) {
        untrustedOrganizations = ids
        untrustedCiphers = cipherIDs
    }

    /// Org-key pinning (see `OrganizationKeyPins`): a substituted key must not receive data.
    private func requireTrustedOrganization(_ id: String?) throws {
        if let id, untrustedOrganizations.contains(id) {
            logger.error("Write into an organization with a changed key refused")
            throw APIError.organizationKeyChanged
        }
    }

    /// Item-scoped writes (attachments, collections, delete, restore) name only the item.
    private func requireTrustedCipher(_ cipherId: String) throws {
        if untrustedCiphers.contains(cipherId) {
            logger.error("Write into an organization item with a changed key refused")
            throw APIError.organizationKeyChanged
        }
    }

    private func requireTrustedUpload(_ signedURL: URL) throws {
        if let owner = uploadOwners[signedURL.absoluteString] { try requireTrustedCipher(owner) }
    }

    private nonisolated enum Transfer {
        case load(limit: Int)
        case uploadData(Data, progress: (@Sendable (Double) -> Void)?)
        case uploadFile(URL, progress: (@Sendable (Double) -> Void)?)
    }

    private func transfer(_ request: URLRequest, _ kind: Transfer) async throws -> (Data, URLResponse) {
        switch kind {
        case .load(let limit):
            return try await load(request, limit: limit)
        case .uploadData(let body, let progress):
            let delegate = progress.map { TransferProgressDelegate(handler: $0) }
            return try await session.upload(for: request, from: body, delegate: delegate)
        case .uploadFile(let url, let progress):
            let delegate = progress.map { TransferProgressDelegate(handler: $0) }
            return try await session.upload(for: request, fromFile: url, delegate: delegate)
        }
    }

    /// Sends `request`; on an explicit 401 refreshes the access token and sends it once more.
    ///
    /// - Only a received 401 is repeated: the server refused the token before doing any work.
    ///   A timeout or lost response is thrown as is, because a write may already have run.
    /// - Requests without the bearer token (prelogin, login, token refresh, signed upload URLs)
    ///   never refresh, so a refresh cannot start another one.
    /// - A second 401 is returned to the caller; there is no loop.
    /// - Nothing is refreshed or repeated once the session ended (`sessionEpoch`).
    private func send(_ request: URLRequest, _ kind: Transfer,
                      callerEndsSession: Bool = false) async throws -> (Data, URLResponse) {
        let epoch = sessionEpoch
        let first = try await transfer(request, kind)
        let prefix = "Bearer "
        guard (first.1 as? HTTPURLResponse)?.statusCode == 401,
              let refreshAuthorization, epoch == sessionEpoch,
              let header = request.value(forHTTPHeaderField: "Authorization"), header.hasPrefix(prefix) else { return first }
        try Task.checkCancellation()

        let rejected = String(header.dropFirst(prefix.count))
        // A different current token means another request already refreshed it.
        if accessToken == rejected {
            logger.info("Access token rejected; refreshing it once")
            do {
                try await refreshAuthorization(rejected)
            } catch SyncError.unauthorized {
                if !callerEndsSession, epoch == sessionEpoch, reportedExpiryEpoch != epoch {
                    reportedExpiryEpoch = epoch
                    await onSessionExpired?()
                }
                throw SyncError.unauthorized
            }
        }
        try Task.checkCancellation()
        guard epoch == sessionEpoch, let token = accessToken else { throw SyncError.sessionChanged }
        var retry = request
        retry.setValue(prefix + token, forHTTPHeaderField: "Authorization")
        return try await transfer(retry, kind)
    }

    /// Streams the response with a byte limit and a redirect guard.
    ///
    /// - Security goal: a hostile or compromised server must not exhaust memory with an
    ///   endless body, and a redirect must not carry the bearer token (or the login hash) to
    ///   another host or to plain HTTP. Redirects are allowed only to HTTPS on the same host
    ///   and port; anything else stops the request.
    private func load(_ request: URLRequest, limit: Int) async throws -> (Data, URLResponse) {
        // Tokens and login hashes never travel over plain HTTP, whatever base URL was set.
        guard request.url?.scheme?.lowercased() == "https" else {
            logger.error("Refused a request that was not HTTPS")
            throw APIError.insecureConnection
        }
        // Chunks arrive as URLSession delivers them (no per-byte iteration), so a
        // 100 MB sync body costs one append per network read.
        return try await BoundedTransfer(limit: limit, redirects: .sameHost).run(request, session: session)
    }

    /// Error text from the server, bounded for display.
    private static func errorText(_ data: Data) -> String {
        String(String(decoding: data.prefix(ResponseLimit.errorText * 4), as: UTF8.self).prefix(ResponseLimit.errorText))
    }

    // MARK: - preLogin

    func preLogin(email: String) async throws -> PreLoginResponse {
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        // Vaultwarden 1.37 serves prelogin only under /identity (b0x42/prizm#80);
        // /api/accounts/prelogin answers 404 there.
        let url = base.appendingPathComponent("identity/accounts/prelogin")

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
        let url = base.appendingPathComponent("identity/connect/token")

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
            "deviceName":      "Prizm",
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
    private func performIdentityToken(request: URLRequest) async throws -> TokenResponse {
        let (data, response) = try await load(request, limit: ResponseLimit.standard)

        guard let http = response as? HTTPURLResponse else {
            throw APIError.httpError(statusCode: 0, body: "")
        }

        logger.debug("[\(http.statusCode)] \(request.httpMethod ?? "?") \(request.url?.path ?? "")")

        if http.statusCode == 400 {
            let body = Self.errorText(data)
            if DebugConfig.isEnabled {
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
            throw APIError.httpError(statusCode: http.statusCode, body: body)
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

    // MARK: - fetchSync

    func fetchSync() async throws -> SyncResponse {
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        var components   = URLComponents(url: base.appendingPathComponent("api/sync"), resolvingAgainstBaseURL: false)!
        components.queryItems = [URLQueryItem(name: "excludeDomains", value: "true")]
        let url          = components.url!

        if DebugConfig.isEnabled {
            logger.debug("[debug] fetchSync → GET \(url.absoluteString, privacy: .private) hasToken=\(self.accessToken != nil, privacy: .private)")
        }

        var request      = baseRequest(url: url)
        request.httpMethod = "GET"
        if let token = accessToken {
            request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }

        let response: SyncResponse = try await perform(request: request, limit: ResponseLimit.sync,
                                                         callerEndsSession: true)
        if DebugConfig.isEnabled {
            logger.debug("[debug] fetchSync ← ciphers=\(response.ciphers.count, privacy: .private) folders=\(response.folders.count, privacy: .private) profileEmail=\(response.profile.email, privacy: .private) hasPrivateKey=\(response.profile.privateKey != nil, privacy: .private)")
        }
        return response
    }

    // MARK: - encryptedFor

    /// Newer Bitwarden servers (Vaultwarden 1.37 among them, web-v2025.6.0 and later) reject cipher
    /// writes without `encryptedFor`, the id of the authenticated user, with
    /// `missing field encryptedFor`. The id is the `sub` claim of the access token (a JWT).
    ///
    /// Security goal: the server compares `encryptedFor` with the user behind the access token and refuses a
    /// cipher that was not encrypted for that user. The token is only read locally here to learn the id; it is
    /// never logged and goes nowhere beyond the `Authorization` header it already travels in.
    private func currentUserId() -> String? {
        guard let token = accessToken else { return nil }
        let parts = token.split(separator: ".")
        guard parts.count >= 2 else { return nil }
        var b64 = String(parts[1]).replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while b64.count % 4 != 0 { b64 += "=" }
        guard let data = Data(base64Encoded: b64),
              let claims = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let sub = claims["sub"] as? String else { return nil }
        return sub
    }

    /// Encodes `body` as JSON and adds `encryptedFor`. For the org wrapper
    /// (`{ cipher: ..., collectionIds: ... }`) pass `nestedIn: "cipher"`.
    private func encodeCipherBody<T: Encodable>(_ body: T, nestedIn key: String? = nil) throws -> Data {
        let data = try JSONEncoder().encode(body)
        guard let userId = currentUserId(),
              var object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else { return data }
        if let key {
            guard var nested = object[key] as? [String: Any] else { return data }
            nested["encryptedFor"] = userId
            // `attachments` in a request is a legacy ID-to-name map; the response array does not
            // decode there. Rewrapped keys travel in `attachments2` instead.
            nested["attachments"] = nil
            object[key] = nested
        } else {
            object["encryptedFor"] = userId
            object["attachments"] = nil
        }
        return try JSONSerialization.data(withJSONObject: object)
    }

    /// Bitwarden answers 400 "…is out of date", Vaultwarden 400 "…out of date. Resync the client…".
    static func isRevisionConflict(code: Int, body: String) -> Bool {
        code == 409 || (code == 400 && ["out of date", "resync", "revision"].contains { body.localizedCaseInsensitiveContains($0) })
    }

    // MARK: - updateCipher

    func fetchCipher(id: String) async throws -> RawCipher {
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        var request = baseRequest(url: base.appendingPathComponent("api/ciphers/\(id)"))
        if let token = accessToken { request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization") }
        return try await perform(request: request)
    }

    func updateCipher(id: String, cipher: RawCipher) async throws -> RawCipher {
        try requireTrustedCipher(id)
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        try requireTrustedOrganization(cipher.organizationId)
        let url = base.appendingPathComponent("api/ciphers/\(id)")

        if DebugConfig.isEnabled {
            logger.debug("[debug] updateCipher → PUT \(url.absoluteString, privacy: .private)")
        }

        var request = baseRequest(url: url)
        request.httpMethod = "PUT"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let token = accessToken {
            request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }

        // Encode the re-encrypted RawCipher as the request body.
        // Field values are already EncStrings — no plaintext leaves the device.
        guard var object = try JSONSerialization.jsonObject(with: encodeCipherBody(cipher)) as? [String: Any] else { throw APIError.decodingFailed }
        object["lastKnownRevisionDate"] = cipher.revisionDate
        request.httpBody = try JSONSerialization.data(withJSONObject: object)

        let updated: RawCipher
        do { updated = try await perform(request: request) }
        catch APIError.httpError(let code, let body) where Self.isRevisionConflict(code: code, body: body) {
            throw VaultError.revisionConflict
        }
        if DebugConfig.isEnabled {
            logger.debug("[debug] updateCipher ← id=\(updated.id, privacy: .private)")
        }
        return updated
    }

    // MARK: - updateCipherCollections

    func updateCipherCollections(id: String, collectionIds: [String]) async throws {
        try requireTrustedCipher(id)
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        let url = base.appendingPathComponent("api/ciphers/\(id)/collections")
        var request = baseRequest(url: url)
        request.httpMethod = "PUT"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let token = accessToken {
            request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        let body = ["collectionIds": collectionIds]
        request.httpBody = try JSONEncoder().encode(body)
        try await performEmpty(request: request)
    }

    // MARK: - softDeleteCipher

    func softDeleteCipher(id: String) async throws {
        try requireTrustedCipher(id)
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        // PUT /api/ciphers/{id}/delete — soft-delete (moves to Trash, sets deletedDate).
        // Do NOT use DELETE /api/ciphers/{id} here; that endpoint permanently removes the cipher.
        let url = base.appendingPathComponent("api/ciphers/\(id)/delete")

        if DebugConfig.isEnabled {
            logger.debug("[debug] softDeleteCipher → PUT \(url.absoluteString, privacy: .private)")
        }

        var request = baseRequest(url: url)
        request.httpMethod = "PUT"
        if let token = accessToken {
            request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }

        try await performEmpty(request: request)
        if DebugConfig.isEnabled {
            logger.debug("[debug] softDeleteCipher ← ok id=\(id, privacy: .private)")
        }
    }

    // MARK: - permanentDeleteCipher

    func permanentDeleteCipher(id: String) async throws {
        try requireTrustedCipher(id)
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        let url = base.appendingPathComponent("api/ciphers/\(id)")

        if DebugConfig.isEnabled {
            logger.debug("[debug] permanentDeleteCipher → DELETE \(url.absoluteString, privacy: .private)")
        }

        var request = baseRequest(url: url)
        request.httpMethod = "DELETE"
        if let token = accessToken {
            request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }

        try await performEmpty(request: request)
        if DebugConfig.isEnabled {
            logger.debug("[debug] permanentDeleteCipher ← ok id=\(id, privacy: .private)")
        }
    }

    // MARK: - restoreCipher

    func restoreCipher(id: String) async throws {
        try requireTrustedCipher(id)
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        let url = base.appendingPathComponent("api/ciphers/\(id)/restore")

        if DebugConfig.isEnabled {
            logger.debug("[debug] restoreCipher → PUT \(url.absoluteString, privacy: .private)")
        }

        var request = baseRequest(url: url)
        request.httpMethod = "PUT"
        if let token = accessToken {
            request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        // No body — the server identifies the cipher by URL path only.
        // Sending Content-Type: application/json with a body causes Vaultwarden to return 400.

        try await performEmpty(request: request)
        if DebugConfig.isEnabled {
            logger.debug("[debug] restoreCipher ← ok id=\(id, privacy: .private)")
        }
    }

    // MARK: - createAttachmentMetadata

    func createAttachmentMetadata(cipherId: String, body: AttachmentMetadataRequest) async throws -> AttachmentMetadataResponse {
        try requireTrustedCipher(cipherId)
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        let url = base.appendingPathComponent("api/ciphers").appendingPathComponent(cipherId).appendingPathComponent("attachment/v2")
        var request = baseRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let token = accessToken { request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization") }
        request.httpBody = try JSONEncoder().encode(body)
        let response: AttachmentMetadataResponse = try await perform(request: request)
        uploadOwners[response.url] = cipherId
        return response
    }

    // MARK: - uploadAttachmentBitwardenHosted

    func uploadAttachmentBitwardenHosted(cipherId: String, attachmentId: String, encryptedBlob: Data,
                                         progress: (@Sendable (Double) -> Void)?) async throws {
        try requireTrustedCipher(cipherId)
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        let url = base.appendingPathComponent("api/ciphers").appendingPathComponent(cipherId).appendingPathComponent("attachment").appendingPathComponent(attachmentId)
        try await uploadMultipart(to: url, fileName: "attachment", blob: encryptedBlob, progress: progress)
    }

    // MARK: - uploadAttachmentAzure

    func uploadAttachmentAzure(signedURL: URL, encryptedBlob: Data,
                               progress: (@Sendable (Double) -> Void)?) async throws {
        try requireTrustedUpload(signedURL)
        // Azure Blob Storage requires `x-ms-blob-type: BlockBlob` on PUT uploads.
        // Reference: https://learn.microsoft.com/en-us/rest/api/storageservices/put-blob
        // The signed URL carries its own SAS token; never attach the Bitwarden bearer token.
        var request = URLRequest(url: signedURL)
        request.httpMethod = "PUT"
        request.setValue("BlockBlob", forHTTPHeaderField: "x-ms-blob-type")
        request.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type")
        do {
            try await performUpload(request, body: encryptedBlob, progress: progress)
        } catch APIError.httpError(let code, _) {
            throw APIError.httpError(statusCode: code, body: "Azure upload failed")
        }
    }

    // MARK: - fetchAttachmentDownloadURL

    func fetchAttachmentDownloadURL(cipherId: String, attachmentId: String) async throws -> AttachmentDownloadResponse {
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        let url = base.appendingPathComponent("api/ciphers").appendingPathComponent(cipherId).appendingPathComponent("attachment").appendingPathComponent(attachmentId)
        var request = baseRequest(url: url)
        request.httpMethod = "GET"
        if let token = accessToken { request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization") }
        return try await perform(request: request)
    }

    // MARK: - deleteAttachment

    func deleteAttachment(cipherId: String, attachmentId: String) async throws {
        try requireTrustedCipher(cipherId)
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        let url = base.appendingPathComponent("api/ciphers").appendingPathComponent(cipherId).appendingPathComponent("attachment").appendingPathComponent(attachmentId)
        var request = baseRequest(url: url)
        request.httpMethod = "DELETE"
        if let token = accessToken { request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization") }
        try await performEmpty(request: request)
    }


    // MARK: - downloadBlob

    func downloadBlob(from url: URL, progress: (@Sendable (Double) -> Void)?) async throws -> Data {
        guard url.scheme?.lowercased() == "https" else { throw APIError.insecureConnection }
        let transfer = BoundedTransfer(limit: ResponseLimit.download, redirects: .httpsOnly, progress: progress)
        let (data, response) = try await transfer.run(URLRequest(url: url), session: session)
        guard let http = response as? HTTPURLResponse else {
            throw APIError.httpError(statusCode: 0, body: "Invalid response")
        }
        guard (200..<300).contains(http.statusCode) else {
            throw APIError.httpError(statusCode: http.statusCode, body: "")
        }
        progress?(1)
        return data
    }

    // MARK: - Transfer helpers

    /// Multipart/form-data with a single `data` field, as the Bitwarden server's direct
    /// upload endpoints (`attachment/{id}`, `sends/{id}/file/{fileId}`) read it.
    private func uploadMultipart(to url: URL, fileName: String, blob: Data,
                                 progress: (@Sendable (Double) -> Void)?) async throws {
        // The file name is an EncString or a constant; strip anything that could break the header.
        let safeName = String(fileName.filter { $0 != "\"" && $0 != "\r" && $0 != "\n" })
        let boundary = UUID().uuidString
        var body = Data()
        body.append(Data("--\(boundary)\r\n".utf8))
        body.append(Data("Content-Disposition: form-data; name=\"data\"; filename=\"\(safeName)\"\r\n".utf8))
        body.append(Data("Content-Type: application/octet-stream\r\n\r\n".utf8))
        body.append(blob)
        body.append(Data("\r\n--\(boundary)--\r\n".utf8))
        defer { body.wipe() }

        var request = baseRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("multipart/form-data; boundary=\(boundary)", forHTTPHeaderField: "Content-Type")
        if let token = accessToken { request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization") }
        try await performUpload(request, body: body, progress: progress)
    }

    /// `upload(for:from:)` rather than `httpBody` so URLSession reports sent bytes to the
    /// task delegate. Cancelling the calling Swift task cancels the URLSession task.
    private func performUpload(_ request: URLRequest, body: Data,
                               progress: (@Sendable (Double) -> Void)?) async throws {
        let (data, response) = try await send(request, .uploadData(body, progress: progress))
        guard let http = response as? HTTPURLResponse else {
            throw APIError.httpError(statusCode: 0, body: "")
        }
        logger.debug("[\(http.statusCode)] \(request.httpMethod ?? "?") upload")
        guard (200..<300).contains(http.statusCode) else {
            logger.error("HTTP \(http.statusCode) for upload")
            throw APIError.httpError(statusCode: http.statusCode, body: Self.errorText(data))
        }
        progress?(1)
    }

    // MARK: - File-based transfers

    func uploadAttachmentBitwardenHosted(cipherId: String, attachmentId: String, encryptedFileURL: URL,
                                         progress: (@Sendable (Double) -> Void)?) async throws {
        try requireTrustedCipher(cipherId)
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        let url = base.appendingPathComponent("api/ciphers").appendingPathComponent(cipherId)
            .appendingPathComponent("attachment").appendingPathComponent(attachmentId)
        try await uploadMultipart(to: url, fileName: "attachment", fileURL: encryptedFileURL, progress: progress)
    }

    func uploadAttachmentAzure(signedURL: URL, encryptedFileURL: URL,
                               progress: (@Sendable (Double) -> Void)?) async throws {
        try requireTrustedUpload(signedURL)
        // Same request as the in-memory variant: BlockBlob PUT, SAS in the URL, no bearer token.
        var request = URLRequest(url: signedURL)
        request.httpMethod = "PUT"
        request.setValue("BlockBlob", forHTTPHeaderField: "x-ms-blob-type")
        request.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type")
        do {
            try await performUpload(request, fromFile: encryptedFileURL, progress: progress)
        } catch APIError.httpError(let code, _) {
            throw APIError.httpError(statusCode: code, body: "Azure upload failed")
        }
    }

    func uploadSendFile(sendId: String, fileId: String, encryptedFileName: String,
                        encryptedFileURL: URL, progress: (@Sendable (Double) -> Void)?) async throws {
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        let url = base.appendingPathComponent("api/sends").appendingPathComponent(sendId)
            .appendingPathComponent("file").appendingPathComponent(fileId)
        try await uploadMultipart(to: url, fileName: encryptedFileName, fileURL: encryptedFileURL, progress: progress)
    }

    /// `URLSession.download` writes to its own temporary file, which the async API does not
    /// delete; it is moved to `destination` or removed here on every path.
    func downloadBlob(from url: URL, to destination: URL,
                      progress: (@Sendable (Double) -> Void)?) async throws {
        try await downloadBlob(from: url, to: destination, expectedBytes: nil, progress: progress)
    }

    /// Streams the body straight into `destination` (created exclusively, 0600) and stops
    /// past the limit; a partial or failed file is removed.
    func downloadBlob(from url: URL, to destination: URL, expectedBytes: Int?,
                      progress: (@Sendable (Double) -> Void)?) async throws {
        guard url.scheme?.lowercased() == "https" else { throw APIError.insecureConnection }
        guard FileManager.default.createFile(atPath: destination.path, contents: nil,
                                             attributes: [.posixPermissions: 0o600]) else {
            throw CocoaError(.fileWriteUnknown)
        }
        do {
            let handle = try FileHandle(forWritingTo: destination)
            defer {
                do { try handle.close() }
                catch { logger.error("download: closing the blob file failed") }
            }
            let transfer = BoundedTransfer(limit: ResponseLimit.download(expected: expectedBytes),
                                           redirects: .httpsOnly, sink: handle, progress: progress)
            let (_, response) = try await transfer.run(URLRequest(url: url), session: session)
            guard let http = response as? HTTPURLResponse else {
                throw APIError.httpError(statusCode: 0, body: "Invalid response")
            }
            guard (200..<300).contains(http.statusCode) else {
                throw APIError.httpError(statusCode: http.statusCode, body: "")
            }
        } catch {
            do { try FileManager.default.removeItem(at: destination) }
            catch { logger.error("download: partial blob could not be removed") }
            throw error
        }
        progress?(1)
    }

    /// Writes the multipart body (prefix, the encrypted file in 1 MiB chunks, suffix) to a
    /// scratch file and uploads it with `upload(for:fromFile:)`, so the body is never held in
    /// memory. The body contains ciphertext only and is removed afterwards.
    private func uploadMultipart(to url: URL, fileName: String, fileURL: URL,
                                 progress: (@Sendable (Double) -> Void)?) async throws {
        let safeName = String(fileName.filter { $0 != "\"" && $0 != "\r" && $0 != "\n" })
        let boundary = UUID().uuidString
        let folder = try scratch.makeFolder()
        defer {
            do { try FileManager.default.removeItem(at: folder) }
            catch { logger.error("upload: multipart body could not be removed") }
        }
        let body = folder.appendingPathComponent("multipart")
        try await MultipartBodyWriter.write(
            prefix: Data(("--\(boundary)\r\n" +
                          "Content-Disposition: form-data; name=\"data\"; filename=\"\(safeName)\"\r\n" +
                          "Content-Type: application/octet-stream\r\n\r\n").utf8),
            fileURL: fileURL,
            suffix: Data("\r\n--\(boundary)--\r\n".utf8),
            to: body)

        var request = baseRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("multipart/form-data; boundary=\(boundary)", forHTTPHeaderField: "Content-Type")
        if let token = accessToken { request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization") }
        try await performUpload(request, fromFile: body, progress: progress)
    }

    private func performUpload(_ request: URLRequest, fromFile fileURL: URL,
                               progress: (@Sendable (Double) -> Void)?) async throws {
        let (data, response) = try await send(request, .uploadFile(fileURL, progress: progress))
        guard let http = response as? HTTPURLResponse else {
            throw APIError.httpError(statusCode: 0, body: "")
        }
        logger.debug("[\(http.statusCode)] \(request.httpMethod ?? "?") upload")
        guard (200..<300).contains(http.statusCode) else {
            logger.error("HTTP \(http.statusCode) for upload")
            throw APIError.httpError(statusCode: http.statusCode, body: Self.errorText(data))
        }
        progress?(1)
    }

    // MARK: - refreshAccessToken

    // MARK: - createCipher

    func createCipher(cipher: RawCipher) async throws -> RawCipher {
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        try requireTrustedOrganization(cipher.organizationId)
        let url = base.appendingPathComponent("api/ciphers")

        if DebugConfig.isEnabled {
            logger.debug("[debug] createCipher → POST \(url.absoluteString, privacy: .private)")
        }

        var request = baseRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let token = accessToken {
            request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        request.httpBody = try encodeCipherBody(cipher)

        let created: RawCipher = try await perform(request: request)
        if DebugConfig.isEnabled {
            logger.debug("[debug] createCipher ← id=\(created.id, privacy: .private)")
        }
        return created
    }

    func shareCipher(id: String, cipher: RawCipher, collectionIds: [String]) async throws -> RawCipher {
        try requireTrustedCipher(id)
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        try requireTrustedOrganization(cipher.organizationId)
        var request = baseRequest(url: base.appendingPathComponent("api/ciphers")
            .appendingPathComponent(id).appendingPathComponent("share"))
        request.httpMethod = "PUT"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let token = accessToken { request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization") }
        guard var object = try JSONSerialization.jsonObject(with: encodeCipherBody(
            OrgCipherCreateRequest(cipher: cipher, collectionIds: collectionIds), nestedIn: "cipher")) as? [String: Any],
              var nested = object["cipher"] as? [String: Any] else { throw APIError.decodingFailed }
        nested["lastKnownRevisionDate"] = cipher.revisionDate
        nested["attachments2"] = Dictionary(uniqueKeysWithValues: (cipher.attachments ?? []).map {
            ($0.id, ["fileName": $0.fileName, "key": $0.key])
        })
        object["cipher"] = nested
        request.httpBody = try JSONSerialization.data(withJSONObject: object)
        do { return try await perform(request: request) }
        catch APIError.httpError(let code, let body) where Self.isRevisionConflict(code: code, body: body) {
            throw VaultError.revisionConflict
        }
    }

    func listSends() async throws -> [RawSend] {
        let response: SendListResponse = try await perform(request: sendRequest(method: "GET"))
        return response.data
    }

    func createSend(_ send: RawSend) async throws -> RawSend {
        var request = try sendRequest(method: "POST")
        request.httpBody = try JSONEncoder().encode(send)
        return try await perform(request: request)
    }

    func deleteSend(id: String) async throws {
        try await performEmpty(request: sendRequest(method: "DELETE", id: id))
    }

    func fetchSend(id: String) async throws -> RawSend {
        try await perform(request: sendRequest(method: "GET", id: id))
    }

    func updateSend(id: String, _ send: RawSend) async throws -> RawSend {
        var request = try sendRequest(method: "PUT", id: id)
        request.httpBody = try JSONEncoder().encode(send)
        return try await perform(request: request)
    }

    func removeSendPassword(id: String) async throws -> RawSend {
        try await perform(request: sendRequest(method: "PUT", id: id, suffix: ["remove-password"]))
    }

    func createFileSend(_ send: RawSend) async throws -> SendFileUploadResponse {
        var request = try sendRequest(method: "POST", suffix: ["file", "v2"])
        request.httpBody = try JSONEncoder().encode(send)
        return try await perform(request: request)
    }

    func uploadSendFile(sendId: String, fileId: String, encryptedFileName: String,
                        encryptedBlob: Data, progress: (@Sendable (Double) -> Void)?) async throws {
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        let url = base.appendingPathComponent("api/sends").appendingPathComponent(sendId)
            .appendingPathComponent("file").appendingPathComponent(fileId)
        try await uploadMultipart(to: url, fileName: encryptedFileName, blob: encryptedBlob, progress: progress)
    }

    func sendFileDownloadURL(accessId: String, fileId: String, passwordHash: String?) async throws -> URL {
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        let url = base.appendingPathComponent("api/sends").appendingPathComponent(accessId)
            .appendingPathComponent("access").appendingPathComponent("file").appendingPathComponent(fileId)
        // Anonymous endpoint, as in the Bitwarden web client: no bearer token is sent.
        var request = baseRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        var body: [String: String] = [:]
        if let passwordHash { body["password"] = passwordHash }
        request.httpBody = try JSONEncoder().encode(body)
        let response: SendFileDownloadResponse = try await perform(request: request)
        guard let resolved = URL(string: response.url, relativeTo: base)?.absoluteURL,
              resolved.scheme?.lowercased() == "https" || resolved.host == base.host else {
            throw APIError.decodingFailed
        }
        return resolved
    }

    private func sendRequest(method: String, id: String? = nil, suffix: [String] = []) throws -> URLRequest {
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        var url = base.appendingPathComponent("api/sends")
        if let id { url.appendPathComponent(id) }
        for component in suffix { url.appendPathComponent(component) }
        var request = baseRequest(url: url)
        request.httpMethod = method
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let token = accessToken { request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization") }
        return request
    }

    // MARK: - createOrgCipher

    /// Wrapper body for `POST /api/ciphers/create` — Bitwarden expects `{ "cipher": ..., "collectionIds": [...] }`.
    private struct OrgCipherCreateRequest: Encodable {
        let cipher: RawCipher
        let collectionIds: [String]
    }

    func createOrgCipher(cipher: RawCipher) async throws -> RawCipher {
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        try requireTrustedOrganization(cipher.organizationId)
        let url = base.appendingPathComponent("api/ciphers/create")

        if DebugConfig.isEnabled {
            logger.debug("[debug] createOrgCipher → POST \(url.absoluteString, privacy: .private)")
        }

        var request = baseRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let token = accessToken {
            request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        let body = OrgCipherCreateRequest(cipher: cipher, collectionIds: cipher.collectionIds)
        request.httpBody = try encodeCipherBody(body, nestedIn: "cipher")

        let created: RawCipher = try await perform(request: request)
        if DebugConfig.isEnabled {
            logger.debug("[debug] createOrgCipher ← id=\(created.id, privacy: .private)")
        }
        return created
    }

    // MARK: - Folder CRUD

    func createFolder(encryptedName: String) async throws -> RawFolder {
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        let url = base.appendingPathComponent("api/folders")
        var request = baseRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let token = accessToken {
            request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        request.httpBody = try JSONEncoder().encode(["name": encryptedName])
        return try await perform(request: request)
    }

    func updateFolder(id: String, encryptedName: String) async throws -> RawFolder {
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        let url = base.appendingPathComponent("api/folders/\(id)")
        var request = baseRequest(url: url)
        request.httpMethod = "PUT"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let token = accessToken {
            request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        request.httpBody = try JSONEncoder().encode(["name": encryptedName])
        return try await perform(request: request)
    }

    func deleteFolder(id: String) async throws {
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        let url = base.appendingPathComponent("api/folders/\(id)")
        var request = baseRequest(url: url)
        request.httpMethod = "DELETE"
        if let token = accessToken {
            request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        try await performEmpty(request: request)
    }

    // MARK: - Collection CRUD

    /// Bitwarden collection body for create/rename — `groups` and `users` default to empty.
    private struct CollectionBody: Encodable {
        let name: String
        let groups: [String]
        let users: [String]
    }

    func createCollection(organizationId: String, encryptedName: String) async throws -> RawCollection {
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        try requireTrustedOrganization(organizationId)
        let url = base.appendingPathComponent("api/organizations/\(organizationId)/collections")
        var request = baseRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let token = accessToken {
            request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        request.httpBody = try JSONEncoder().encode(CollectionBody(name: encryptedName, groups: [], users: []))
        return try await perform(request: request)
    }

    func renameCollection(id: String, organizationId: String, encryptedName: String) async throws -> RawCollection {
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        try requireTrustedOrganization(organizationId)
        let url = base.appendingPathComponent("api/organizations/\(organizationId)/collections/\(id)")
        var request = baseRequest(url: url)
        request.httpMethod = "PUT"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let token = accessToken {
            request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        request.httpBody = try JSONEncoder().encode(CollectionBody(name: encryptedName, groups: [], users: []))
        return try await perform(request: request)
    }

    func deleteCollection(id: String, organizationId: String) async throws {
        try requireTrustedOrganization(organizationId)
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        let url = base.appendingPathComponent("api/organizations/\(organizationId)/collections/\(id)")
        var request = baseRequest(url: url)
        request.httpMethod = "DELETE"
        if let token = accessToken {
            request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        try await performEmpty(request: request)
    }

    // MARK: - Cipher partial / move

    func updateCipherPartial(id: String, folderId: String?, favorite: Bool) async throws {
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        let url = base.appendingPathComponent("api/ciphers/\(id)/partial")
        var request = baseRequest(url: url)
        request.httpMethod = "PUT"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let token = accessToken {
            request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        var body: [String: Any] = ["favorite": favorite]
        body["folderId"] = folderId as Any
        request.httpBody = try JSONSerialization.data(withJSONObject: body)
        try await performEmpty(request: request)
    }

    func moveCiphersToFolder(ids: [String], folderId: String?) async throws {
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        let url = base.appendingPathComponent("api/ciphers/move")
        var request = baseRequest(url: url)
        request.httpMethod = "PUT"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let token = accessToken {
            request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        var body: [String: Any] = ["ids": ids]
        if let folderId { body["folderId"] = folderId }
        request.httpBody = try JSONSerialization.data(withJSONObject: body)
        try await performEmpty(request: request)
    }

    func refreshAccessToken(refreshToken: String) async throws -> (accessToken: String, refreshToken: String?) {
        guard let base = baseURL else { throw APIError.baseURLNotSet }
        let url = base.appendingPathComponent("identity/connect/token")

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

    // MARK: - Private helpers

    /// Builds a `URLRequest` pre-loaded with mandatory Bitwarden client identification headers.
    private func baseRequest(url: URL) -> URLRequest {
        var req = URLRequest(url: url)
        req.setValue(ClientHeaders.userAgent,     forHTTPHeaderField: "User-Agent")
        req.setValue("application/json",          forHTTPHeaderField: "Accept")
        req.setValue(ClientHeaders.clientVersion, forHTTPHeaderField: "X-Client-Version")
        req.setValue(ClientHeaders.clientVersion, forHTTPHeaderField: "Bitwarden-Client-Version")
        return req
    }

    /// Sends `request`, checks the HTTP status code, and decodes the JSON response body.
    ///
    /// - Throws: `APIError.httpError` on non-2xx status codes; `APIError.decodingFailed` on JSON errors.
    private func perform<T: Decodable>(request: URLRequest, limit: Int = ResponseLimit.standard,
                                       callerEndsSession: Bool = false) async throws -> T {
        let (data, response) = try await send(request, .load(limit: limit), callerEndsSession: callerEndsSession)

        guard let http = response as? HTTPURLResponse else {
            throw APIError.httpError(statusCode: 0, body: "")
        }

        logger.debug("[\(http.statusCode)] \(request.httpMethod ?? "?") \(request.url?.path ?? "")")
        if DebugConfig.isEnabled {
            logger.debug("[debug] perform [\(http.statusCode)] \(request.httpMethod ?? "?") \(request.url?.absoluteString ?? "", privacy: .private) responseBytes=\(data.count, privacy: .private)")
        }

        guard (200..<300).contains(http.statusCode) else {
            let body = Self.errorText(data)
            // Scrub: do not log response body (may contain tokens or error details with PII).
            logger.error("HTTP \(http.statusCode) for \(request.url?.path ?? "unknown")")
            if DebugConfig.isEnabled {
                // Log only top-level JSON keys on error, never values.
                if let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
                    let keys = json.keys.sorted().joined(separator: ", ")
                    logger.debug("[debug] error body keys: [\(keys, privacy: .private)]")
                } else {
                    logger.debug("[debug] error body (non-JSON, \(data.count, privacy: .private) bytes)")
                }
            }
            throw APIError.httpError(statusCode: http.statusCode, body: body)
        }

        do {
            let decoded = try JSONDecoder().decode(T.self, from: data)
            if var sync = decoded as? SyncResponse {
                sync.encryptedPayload = data
                guard let result = sync as? T else { throw APIError.decodingFailed }
                return result
            }
            if DebugConfig.isEnabled {
                logger.debug("[debug] decoded \(T.self, privacy: .private) OK")
            }
            return decoded
        } catch {
            logger.error("Decoding failed for \(T.self)")
            if DebugConfig.isEnabled {
                logger.debug("[debug] response decoding failed")
                if let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
                    let keys = json.keys.sorted().joined(separator: ", ")
                    logger.debug("[debug] response body keys: [\(keys, privacy: .private)]")
                } else {
                    logger.debug("[debug] non-JSON response omitted")
                }
            }
            throw APIError.decodingFailed
        }
    }

    /// Sends `request` and checks the HTTP status code, discarding the response body.
    ///
    /// Used for endpoints that return 200/204 with no meaningful response body
    /// (soft-delete, restore, purge). Throws `APIError.httpError` on non-2xx responses.
    private func performEmpty(request: URLRequest) async throws {
        let (data, response) = try await send(request, .load(limit: ResponseLimit.standard))

        guard let http = response as? HTTPURLResponse else {
            throw APIError.httpError(statusCode: 0, body: "")
        }

        logger.debug("[\(http.statusCode)] \(request.httpMethod ?? "?") \(request.url?.path ?? "")")

        guard (200..<300).contains(http.statusCode) else {
            let body = Self.errorText(data)
            logger.error("HTTP \(http.statusCode) for \(request.url?.path ?? "unknown")")
            throw APIError.httpError(statusCode: http.statusCode, body: body)
        }
    }

    /// Character set safe for `application/x-www-form-urlencoded` values.
    ///
    /// Must be RFC 3986 unreserved characters only: `A-Z a-z 0-9 - _ . ~`
    /// `.urlQueryAllowed` is intentionally NOT used here because it permits `+`, `=`, and `&`,
    /// which are field separators in form encoding.  In particular, a `+` in a value is decoded
    /// as a space by all HTTP servers — this would silently corrupt a base64 password hash that
    /// contains `+` or ends with `=` padding.
    private static let formValueAllowed: CharacterSet = {
        var cs = CharacterSet.alphanumerics
        cs.insert(charactersIn: "-._~")
        return cs
    }()

    /// Encodes a `[String: String]` dictionary as `application/x-www-form-urlencoded` data.
    private func formEncoded(_ params: [String: String]) -> Data {
        params
            .map { key, value in
                let k = key.addingPercentEncoding(withAllowedCharacters: Self.formValueAllowed) ?? key
                let v = value.addingPercentEncoding(withAllowedCharacters: Self.formValueAllowed) ?? value
                return "\(k)=\(v)"
            }
            .joined(separator: "&")
            .data(using: .utf8) ?? Data()
    }
}

extension PrizmAPIClientProtocol {
    func fetchCipher(id: String) async throws -> RawCipher { throw APIError.decodingFailed }

    // Progress-free forms keep call sites that do not show progress short.
    func uploadAttachmentBitwardenHosted(cipherId: String, attachmentId: String, encryptedBlob: Data) async throws {
        try await uploadAttachmentBitwardenHosted(cipherId: cipherId, attachmentId: attachmentId,
                                                  encryptedBlob: encryptedBlob, progress: nil)
    }
    func uploadAttachmentAzure(signedURL: URL, encryptedBlob: Data) async throws {
        try await uploadAttachmentAzure(signedURL: signedURL, encryptedBlob: encryptedBlob, progress: nil)
    }
    func downloadBlob(from url: URL) async throws -> Data {
        try await downloadBlob(from: url, progress: nil)
    }

    // In-memory fallbacks for conformers without streaming (test doubles). The real client
    // implements all four without loading the whole blob.
    func uploadAttachmentBitwardenHosted(cipherId: String, attachmentId: String, encryptedFileURL: URL,
                                         progress: (@Sendable (Double) -> Void)?) async throws {
        try await uploadAttachmentBitwardenHosted(cipherId: cipherId, attachmentId: attachmentId,
                                                  encryptedBlob: Data(contentsOf: encryptedFileURL),
                                                  progress: progress)
    }
    func uploadAttachmentAzure(signedURL: URL, encryptedFileURL: URL,
                               progress: (@Sendable (Double) -> Void)?) async throws {
        try await uploadAttachmentAzure(signedURL: signedURL, encryptedBlob: Data(contentsOf: encryptedFileURL),
                                        progress: progress)
    }
    func uploadSendFile(sendId: String, fileId: String, encryptedFileName: String,
                        encryptedFileURL: URL, progress: (@Sendable (Double) -> Void)?) async throws {
        try await uploadSendFile(sendId: sendId, fileId: fileId, encryptedFileName: encryptedFileName,
                                 encryptedBlob: Data(contentsOf: encryptedFileURL), progress: progress)
    }
    func downloadBlob(from url: URL, to destination: URL,
                      progress: (@Sendable (Double) -> Void)?) async throws {
        let data = try await downloadBlob(from: url, progress: progress)
        try TransferScratch.createPrivateFile(at: destination)
        try data.write(to: destination)
    }
}

/// Assembles a single-part multipart/form-data body on disk, off the caller's actor.
nonisolated enum MultipartBodyWriter {
    @concurrent static func write(prefix: Data, fileURL: URL, suffix: Data, to destination: URL) async throws {
        try TransferScratch.createPrivateFile(at: destination)
        let output = try FileHandle(forWritingTo: destination)
        let input: FileHandle
        do { input = try FileHandle(forReadingFrom: fileURL) } catch {
            try output.close()
            throw error
        }
        do {
            try output.write(contentsOf: prefix)
            while let chunk = try input.read(upToCount: EncryptedFileStream.defaultChunkSize), !chunk.isEmpty {
                try output.write(contentsOf: chunk)
            }
            try output.write(contentsOf: suffix)
            try input.close()
            try output.close()
        } catch {
            try? input.close()    // The write error below is what matters.
            try? output.close()
            throw error
        }
    }
}

/// Forwards URLSession transfer progress for one task to a callback.
///
/// Uploads report through `didSendBodyData`. Downloads observe the task's `Progress`, which
/// URLSession hands over in `didCreateTask` for the async convenience APIs (macOS 13+). When
/// the server sends no Content-Length the fraction stays 0 and callers show an indeterminate bar.
/// Callbacks arrive on URLSession's delegate queue, never the main actor.
nonisolated final class TransferProgressDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    private let handler: @Sendable (Double) -> Void
    private let lock = NSLock()
    private var observation: NSKeyValueObservation?

    init(handler: @escaping @Sendable (Double) -> Void) {
        self.handler = handler
    }

    deinit { observation?.invalidate() }

    func urlSession(_ session: URLSession, didCreateTask task: URLSessionTask) {
        let handler = self.handler
        let observation = task.progress.observe(\.fractionCompleted, options: [.new]) { progress, _ in
            handler(min(max(progress.fractionCompleted, 0), 1))
        }
        lock.lock()
        self.observation?.invalidate()
        self.observation = observation
        lock.unlock()
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didSendBodyData bytesSent: Int64,
                    totalBytesSent: Int64, totalBytesExpectedToSend: Int64) {
        guard totalBytesExpectedToSend > 0 else { return }
        handler(min(Double(totalBytesSent) / Double(totalBytesExpectedToSend), 1))
    }
}

/// Allows redirects only to HTTPS on the original host and port (see `load`).
nonisolated final class SameHostRedirectGuard: NSObject, URLSessionTaskDelegate, Sendable {
    private let state = Mutex(false)
    var blocked: Bool { state.withLock { $0 } }

    static func allows(from original: URL?, to target: URL?) -> Bool {
        guard let original, let target, target.scheme?.lowercased() == "https",
              let host = target.host?.lowercased(), host == original.host?.lowercased(),
              (target.port ?? 443) == (original.port ?? 443), target.user == nil, target.password == nil else { return false }
        return true
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        // The async form of this method crashes the Swift 6.4 compiler.
        guard Self.allows(from: task.originalRequest?.url, to: request.url) else {
            state.withLock { $0 = true }
            task.cancel()
            return completionHandler(nil)
        }
        completionHandler(request)
    }
}

/// Receives a response body in the chunks URLSession delivers, enforcing a byte limit
/// and a redirect policy, into memory or straight into a file.
///
/// - Security goal: a hostile server (or download host) cannot exhaust memory or disk with
///   an endless body, and a redirect cannot carry a request to plain HTTP, or (for API
///   calls, which carry the bearer token) to another host.
/// - Intentionally NOT done: the body is not inspected; callers decode or decrypt it.
nonisolated final class BoundedTransfer: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    enum Redirects { case sameHost, httpsOnly }

    private let limit: Int
    private let redirects: Redirects
    private let sink: FileHandle?
    private let progress: (@Sendable (Double) -> Void)?
    private let lock = NSLock()
    // Guarded by `lock`.
    private var body = Data()
    private var received = 0
    private var expected: Int64 = -1
    private var response: URLResponse?
    private var failure: (any Error)?
    private var continuation: CheckedContinuation<(Data, URLResponse), any Error>?

    init(limit: Int, redirects: Redirects, sink: FileHandle? = nil,
         progress: (@Sendable (Double) -> Void)? = nil) {
        self.limit = limit
        self.redirects = redirects
        self.sink = sink
        self.progress = progress
    }

    func run(_ request: URLRequest, session: URLSession) async throws -> (Data, URLResponse) {
        let task = session.dataTask(with: request)
        task.delegate = self
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                lock.withLock { self.continuation = continuation }
                task.resume()
            }
        } onCancel: {
            task.cancel()
        }
    }

    private func fail(_ error: any Error, _ task: URLSessionTask) {
        lock.withLock { if failure == nil { failure = error } }
        task.cancel()
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask,
                    didReceive response: URLResponse,
                    completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        lock.withLock {
            self.response = response
            expected = response.expectedContentLength
        }
        if response.expectedContentLength > Int64(limit) {
            fail(APIError.responseTooLarge, dataTask)
            return completionHandler(.cancel)
        }
        // An error page must not end up in the blob file.
        if sink != nil, let http = response as? HTTPURLResponse, !(200..<300).contains(http.statusCode) {
            fail(APIError.httpError(statusCode: http.statusCode, body: ""), dataTask)
            return completionHandler(.cancel)
        }
        completionHandler(.allow)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        let (total, expected, over) = lock.withLock { () -> (Int, Int64, Bool) in
            received += data.count
            return (received, self.expected, received > limit)
        }
        if over {
            fail(APIError.responseTooLarge, dataTask)
            return
        }
        if let sink {
            do { try sink.write(contentsOf: data) }
            catch { fail(error, dataTask); return }
        } else {
            lock.withLock { body.append(data) }
        }
        if let progress, expected > 0 { progress(min(Double(total) / Double(expected), 1)) }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        let allowed: Bool
        switch redirects {
        case .sameHost: allowed = SameHostRedirectGuard.allows(from: task.originalRequest?.url, to: request.url)
        case .httpsOnly: allowed = request.url?.scheme?.lowercased() == "https"
        }
        guard allowed else {
            fail(APIError.untrustedRedirect, task)
            return completionHandler(nil)
        }
        completionHandler(request)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: (any Error)?) {
        let (continuation, result) = lock.withLock { () -> (CheckedContinuation<(Data, URLResponse), any Error>?, Result<(Data, URLResponse), any Error>) in
            let waiting = self.continuation
            self.continuation = nil
            if let failure { return (waiting, .failure(failure)) }
            if let error { return (waiting, .failure(error)) }
            guard let response else { return (waiting, .failure(URLError(.badServerResponse))) }
            let data = body
            body = Data()
            return (waiting, .success((data, response)))
        }
        continuation?.resume(with: result)
    }
}
