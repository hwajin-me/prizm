import Foundation

// MARK: - Transfer progress

/// Receives the transferred fraction (0...1) of an upload or download. Called off the main
/// actor; implementations hop to the main actor themselves before touching UI state.
typealias TransferProgress = @Sendable (Double) -> Void

/// Attachment limits shared by the Presentation checks and the Data layer guard.
nonisolated enum AttachmentLimits {
    /// Bitwarden's attachment limit (500 MB), checked before a file is read.
    static let maximumBytes = 500 * 1024 * 1024

    static func tooLargeMessage(bytes: Int) -> String {
        "\(ByteCountFormatter.string(fromByteCount: Int64(bytes), countStyle: .file)) is larger than the 500 MB attachment limit."
    }
}

/// Attachment failures that the UI explains to the user.
nonisolated enum AttachmentTransferError: Error, Equatable, LocalizedError {
    case tooLarge(bytes: Int)
    case unreadableFile
    /// The upload failed and the half-registered attachment was removed again.
    case uploadFailedRolledBack
    /// The upload failed and the half-registered attachment could not be removed.
    case uploadFailedNeedsCleanup

    var errorDescription: String? {
        switch self {
        case .tooLarge(let bytes): AttachmentLimits.tooLargeMessage(bytes: bytes)
        case .unreadableFile: "The file could not be read."
        case .uploadFailedRolledBack: "The upload failed. Nothing was added to the item."
        case .uploadFailedNeedsCleanup:
            "The upload failed and an incomplete attachment remains. Delete it from the item."
        }
    }
}

// MARK: - AttachmentTransferRepository

/// Progress-reporting transfers on top of `AttachmentRepository`.
///
/// Separate from `AttachmentRepository` so existing conformers keep compiling; the
/// production `AttachmentRepositoryImpl` implements both.
protocol AttachmentTransferRepository: AttachmentRepository {
    /// Reads, encrypts and uploads the file at `fileURL` off the main actor. Rolls the
    /// server-side attachment back if the blob upload fails or is cancelled.
    func upload(cipherId: String, fileName: String, fileURL: URL, cipherKey: Data,
                progress: TransferProgress?) async throws -> Attachment

    func download(cipherId: String, attachment: Attachment, cipherKey: Data,
                  progress: TransferProgress?) async throws -> Data

    /// Downloads and decrypts into a private plaintext file, keeping memory near one chunk.
    /// The MAC of the whole file is verified before any plaintext is written.
    func downloadToFile(cipherId: String, attachment: Attachment, cipherKey: Data,
                        progress: TransferProgress?) async throws -> DecryptedFile
}

extension AttachmentTransferRepository {
    /// Fallback for conformers without a streaming path (test doubles).
    func downloadToFile(cipherId: String, attachment: Attachment, cipherKey: Data,
                        progress: TransferProgress?) async throws -> DecryptedFile {
        var data = try await download(cipherId: cipherId, attachment: attachment, cipherKey: cipherKey,
                                      progress: progress)
        defer { data.wipe() }
        return try await DecryptedFileWriter.write(data, scratch: .standard)
    }
}

/// Writes an in-memory plaintext into a private scratch file, off the main actor.
nonisolated enum DecryptedFileWriter {
    @concurrent static func write(_ data: Data, scratch: TransferScratch) async throws -> DecryptedFile {
        let folder = try scratch.makeFolder()
        let url = folder.appendingPathComponent("plaintext")
        do {
            try TransferScratch.createPrivateFile(at: url)
            try data.write(to: url)
        } catch {
            try? scratch.removeFolder(folder)   // Rethrown below; the folder is empty or partial.
            throw error
        }
        return DecryptedFile(url: url, byteCount: data.count)
    }
}

// MARK: - UploadAttachmentUseCase

/// Encrypts and uploads a file as a new attachment to a vault cipher.
///
/// The cipher key is resolved internally via `VaultKeyService` — it is NEVER a
/// parameter on `execute(...)`. This keeps key material out of the Presentation layer
/// and enforces the encryption boundary at the Data layer (Constitution §II/§III).
///
/// Implemented by `UploadAttachmentUseCaseImpl` in the Data layer.
protocol UploadAttachmentUseCase: AnyObject {

    /// Uploads `data` as a new attachment named `fileName` to the given cipher.
    ///
    /// - Parameters:
    ///   - cipherId:  The vault item to attach the file to.
    ///   - fileName:  Plaintext file name.
    ///   - data:      Raw file bytes.
    /// - Returns: The newly created `Attachment` record (`isUploadIncomplete = false`).
    /// - Throws: `AttachmentError.premiumRequired` on HTTP 402.
    /// - Throws: `VaultError.vaultLocked` if the vault is locked.
    func execute(cipherId: String, fileName: String, data: Data) async throws -> Attachment

    /// Uploads the file at `fileURL`. The file is read, encrypted and sent off the main actor;
    /// `progress` reports the uploaded fraction. Cancelling the calling task cancels the
    /// transfer and removes the half-created attachment.
    func execute(cipherId: String, fileName: String, fileURL: URL,
                 progress: TransferProgress?) async throws -> Attachment
}

extension UploadAttachmentUseCase {
    /// Fallback for conformers without streaming support: read off the main actor, then upload.
    func execute(cipherId: String, fileName: String, fileURL: URL,
                 progress: TransferProgress?) async throws -> Attachment {
        var data = try await AttachmentFileReader.read(fileURL)
        defer { data.wipe() }
        let attachment = try await execute(cipherId: cipherId, fileName: fileName, data: data)
        progress?(1)
        return attachment
    }
}

/// File reads for attachment uploads, always off the main actor.
nonisolated enum AttachmentFileReader {
    /// Checks the size before reading so an oversized file never lands in memory.
    @concurrent static func read(_ url: URL) async throws -> Data {
        let size = try url.resourceValues(forKeys: [.fileSizeKey]).fileSize ?? 0
        guard size <= AttachmentLimits.maximumBytes else { throw AttachmentTransferError.tooLarge(bytes: size) }
        do { return try Data(contentsOf: url) } catch { throw AttachmentTransferError.unreadableFile }
    }
}

// MARK: - TransferScratch

/// Private scratch space for transfers: encrypted blobs on their way to or from the server
/// and decrypted files before they are handed to the user. Keeps memory use near one
/// chunk instead of several copies of the whole file.
///
/// - Security goal: plaintext never lands where another user or app can read it. Every
///   transfer gets its own folder (0700) and files are created 0600 inside the app's
///   sandboxed temporary directory. Plaintext files are unlinked at once and then
///   overwritten with zeros in the background (`shred`, `overwriteAndDelete`). On APFS, copy-on-write may keep old blocks, so this reduces but
///   cannot guarantee removal; FileVault is the real protection for data at rest.
/// - Lifetime: the code that creates a file removes it when done; `purgeAll()` runs on lock,
///   quit and launch (`AttachmentTempFileManager`) for anything a crash or lock left behind.
nonisolated struct TransferScratch: Sendable {
    let root: URL

    /// The app's scratch folder. Tests pass their own root instead.
    static let standard = TransferScratch(root: FileManager.default.temporaryDirectory
        .appendingPathComponent(folderName, isDirectory: true))

    /// Parallel test processes share the temporary directory, and a lock in one would purge the
    /// files of another, so each gets its own folder.
    private static var folderName: String {
        ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] == nil
            ? "VaultPassTransfers" : "VaultPassTransfers-\(ProcessInfo.processInfo.processIdentifier)"
    }

    private static let chunkSize = 1 << 20

    /// A new, empty folder only this user can open.
    func makeFolder() throws -> URL {
        let folder = root.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        return folder
    }

    /// Creates an empty file (0600). Fails if something already exists at `url`.
    static func createPrivateFile(at url: URL) throws {
        guard !FileManager.default.fileExists(atPath: url.path),
              FileManager.default.createFile(atPath: url.path, contents: nil,
                                             attributes: [.posixPermissions: 0o600]) else {
            throw CocoaError(.fileWriteFileExists)
        }
    }

    /// Overwrites a file with zeros in 1 MiB chunks, then deletes it, and deletes its folder
    /// when that folder is a scratch folder left empty. Throws when the file stays on disk.
    func shred(_ url: URL) throws {
        try Self.overwriteAndDelete(url)
        let folder = url.deletingLastPathComponent()
        if folder.deletingLastPathComponent().standardizedFileURL == root.standardizedFileURL,
           (try? FileManager.default.contentsOfDirectory(atPath: folder.path))?.isEmpty == true {
            try FileManager.default.removeItem(at: folder)
        }
    }

    /// `shred`, run on the concurrent pool: overwriting a large file must not block the main actor.
    @concurrent func shredInBackground(_ url: URL) async throws {
        try shred(url)
    }

    /// Removes one scratch folder and everything in it, overwriting each file first.
    func removeFolder(_ folder: URL) throws {
        if let files = FileManager.default.enumerator(at: folder, includingPropertiesForKeys: nil) {
            for case let file as URL in files where !file.hasDirectoryPath {
                try Self.overwriteAndDelete(file)
            }
        }
        if FileManager.default.fileExists(atPath: folder.path) {
            try FileManager.default.removeItem(at: folder)
        }
    }

    /// Removes everything under `root`. Returns how many entries could not be removed.
    @discardableResult
    func purgeAll() -> Int {
        guard let entries = try? FileManager.default.contentsOfDirectory(at: root, includingPropertiesForKeys: nil) else {
            return 0   // No scratch folder yet: nothing to remove.
        }
        var failures = 0
        for entry in entries {
            do {
                var isFolder: ObjCBool = false
                _ = FileManager.default.fileExists(atPath: entry.path, isDirectory: &isFolder)
                if isFolder.boolValue { try removeFolder(entry) } else { try Self.overwriteAndDelete(entry) }
            } catch {
                failures += 1
            }
        }
        return failures
    }

    /// Deletes a file at once and overwrites its contents later.
    ///
    /// Choice (see also the type comment): the path is unlinked synchronously, so no app,
    /// Quick Look or later `open` can reach the plaintext and deletion always completes, even
    /// on lock or quit. The zero overwrite then runs on a background queue through a
    /// descriptor opened before the unlink, so a 500 MB file never blocks the caller. If the
    /// app exits first the overwrite is skipped; the blocks are freed when the descriptor
    /// closes. On APFS (copy-on-write, SSD wear levelling) an overwrite never guaranteed
    /// erasure anyway; FileVault is the real protection.
    static func overwriteAndDelete(_ url: URL, onScrubFailure: (@Sendable (Error) -> Void)? = nil) throws {
        guard FileManager.default.fileExists(atPath: url.path) else { return }
        // A file we cannot open for writing (e.g. read-only) is still deleted.
        let handle = try? FileHandle(forUpdating: url)
        do {
            try FileManager.default.removeItem(at: url)
        } catch {
            try? handle?.close()   // The unlink error below is what matters.
            throw error
        }
        guard let handle else { return }
        let job = ScrubJob(handle: handle, chunkSize: chunkSize, onFailure: onScrubFailure)
        scrubQueue.async { job.run() }
    }

    /// Serial, low-priority queue for overwrites of already-unlinked files.
    static let scrubQueue = DispatchQueue(label: "com.vaultpass.scrub", qos: .utility)

    /// Blocks until every queued overwrite has finished. Tests use it; the app never waits.
    static func waitForScrubbing() {
        scrubQueue.sync {}
    }

    /// Size of a regular file in bytes.
    static func size(of url: URL) throws -> Int {
        let attributes = try FileManager.default.attributesOfItem(atPath: url.path)
        return (attributes[.size] as? NSNumber)?.intValue ?? 0
    }
}

/// One background overwrite of an unlinked file through its still-open descriptor.
/// The handle is used only on `TransferScratch.scrubQueue`.
nonisolated final class ScrubJob: @unchecked Sendable {
    private let handle: FileHandle
    private let chunkSize: Int
    private let onFailure: (@Sendable (Error) -> Void)?

    init(handle: FileHandle, chunkSize: Int, onFailure: (@Sendable (Error) -> Void)?) {
        self.handle = handle
        self.chunkSize = chunkSize
        self.onFailure = onFailure
    }

    func run() {
        do {
            let size = try handle.seekToEnd()
            try handle.seek(toOffset: 0)
            var remaining = size
            let zeros = Data(count: chunkSize)
            while remaining > 0 {
                let count = Int(min(UInt64(chunkSize), remaining))
                try handle.write(contentsOf: zeros.prefix(count))
                remaining -= UInt64(count)
            }
            try handle.synchronize()
            try handle.close()
        } catch {
            try? handle.close()   // Reported below; the file is already unlinked.
            onFailure?(error)
        }
    }
}
