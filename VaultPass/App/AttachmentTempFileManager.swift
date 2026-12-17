#if canImport(AppKit)
import AppKit
#else
import UIKit
#endif
import Foundation
import os.log

// MARK: - AttachmentTempFileManager

/// Tracks the plaintext files written to open or preview attachments and removes them.
///
/// Placed in the App layer because it imports `AppKit` (`NSApplication`) per the
/// Clean Architecture constraint in CLAUDE.md (§II). `AttachmentRowViewModel` in the
/// Presentation layer depends on the `TempFileManaging` protocol, never this concrete type.
///
/// - Security goal: limit how long decrypted attachments exist on disk.
/// - Removal points:
///   - Quick Look preview closes → `remove(url:)`.
///   - Vault locks (`.vaultDidLock`) or the app quits → `removeAll()`.
///   - Next launch → `init` purges the private folder, covering crashes and force quits.
/// - What is NOT done: files opened in another app are not removed on a timer, because the
///   other app may still be reading them (large PDFs and media are read lazily). They live
///   until lock, quit or the next launch.
/// - Each file is unlinked at once (so removal on preview close, lock and quit always
///   completes without blocking the caller) and then overwritten with zeros on a background
///   queue through a descriptor opened before the unlink. If the app exits first, the
///   overwrite is skipped. Overwriting reduces, but cannot guarantee removal of, plaintext on
///   APFS (copy-on-write may keep old blocks); FileVault is the real protection at rest.
///
/// Thread safety: state is guarded by `lock`; notification callbacks may arrive on any thread.
nonisolated final class AttachmentTempFileManager: TempFileManaging, @unchecked Sendable {

    static let folderName = "VaultPassOpenedAttachments"

    // MARK: - Types

    private struct Entry {
        let url:         URL
        let deleteAfter: Date
    }

    // MARK: - State

    /// Private folder inside the sandbox temporary directory; one random subfolder per file.
    let directory: URL
    /// Transfer scratch space purged together with this folder; tests pass their own.
    private let transferScratch: TransferScratch
    private var entries: [Entry] = []
    #if canImport(AppKit)
    private static let willTerminate = NSApplication.willTerminateNotification
    #else
    private static let willTerminate = UIApplication.willTerminateNotification
    #endif
    private let lock = NSLock()
    private var observers: [NSObjectProtocol] = []

    private let logger = Logger(subsystem: "com.vaultpass", category: "attachments")

    // MARK: - Init

    /// - Parameters:
    ///   - directory: Folder for plaintext copies. Tests pass a temporary folder.
    ///   - observeLifecycle: Registers for vault lock and app termination. Tests pass `false`.
    init(directory: URL = FileManager.default.temporaryDirectory
            .appendingPathComponent(AttachmentTempFileManager.folderName, isDirectory: true),
         observeLifecycle: Bool = true,
         transferScratch: TransferScratch = .standard) {
        self.directory = directory
        self.transferScratch = transferScratch
        purgeLeftovers()
        guard observeLifecycle else { return }
        let center = NotificationCenter.default
        // Transfer scratch files (encrypted blobs and decrypted files not yet handed over)
        // follow the same lifetime: launch, lock and quit remove them.
        purgeTransferScratch()
        observers.append(center.addObserver(forName: .vaultDidLock, object: nil, queue: nil) { [weak self] _ in
            self?.removeAll()
            self?.purgeTransferScratch()
        })
        observers.append(center.addObserver(forName: Self.willTerminate,
                                            object: nil, queue: nil) { [weak self] _ in
            self?.removeAll()
            self?.purgeTransferScratch()
        })
    }

    deinit {
        for observer in observers { NotificationCenter.default.removeObserver(observer) }
    }

    // MARK: - TempFileManaging

    func makeFile(named fileName: String, data: Data) async throws -> URL {
        let url = try await TempFileWriter.write(data, named: fileName, in: directory)
        register(url: url)
        return url
    }

    /// Moves a decrypted scratch file in (no copy, no read into memory) and tracks it.
    func adopt(_ file: DecryptedFile, named fileName: String) async throws -> URL {
        let url = try await TempFileWriter.move(file.url, named: fileName, into: directory)
        register(url: url)
        return url
    }

    /// Tracks `url` until it is removed explicitly, on lock, on quit or at the next launch.
    func register(url: URL) {
        register(url: url, deleteAfter: .distantFuture)
    }

    /// Tracks `url` with a deadline for `cleanup()`. Exposed for tests.
    func register(url: URL, deleteAfter: Date) {
        lock.lock()
        entries.append(Entry(url: url, deleteAfter: deleteAfter))
        lock.unlock()
        logger.debug("tempFile registered")
    }

    func remove(url: URL) {
        lock.lock()
        let matching = entries.filter { $0.url == url }
        entries.removeAll { $0.url == url }
        lock.unlock()
        for entry in matching { Self.zeroAndDelete(entry.url, privateRoot: directory) }
    }

    func removeAll() {
        lock.lock()
        let all = entries
        entries.removeAll()
        lock.unlock()
        for entry in all { Self.zeroAndDelete(entry.url, privateRoot: directory) }
        if !all.isEmpty { logger.info("tempFile removed \(all.count, privacy: .public) files") }
    }

    /// Zeroes and deletes all entries whose deadline has passed.
    func cleanup() {
        let now = Date()
        lock.lock()
        let expired = entries.filter { $0.deleteAfter <= now }
        entries.removeAll { $0.deleteAfter <= now }
        lock.unlock()
        for entry in expired { Self.zeroAndDelete(entry.url, privateRoot: directory) }
    }

    // MARK: - Private

    /// Only with `observeLifecycle`; tests pass their own scratch root.
    private func purgeTransferScratch() {
        let failures = transferScratch.purgeAll()
        if failures > 0 { logger.error("transfer scratch: \(failures, privacy: .public) entries could not be removed") }
    }

    /// Removes whatever an earlier run left behind (crash, force quit, power loss).
    private func purgeLeftovers() {
        let manager = FileManager.default
        guard let leftovers = try? manager.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil) else {
            return   // No folder yet: nothing was left behind.
        }
        for item in leftovers {
            do {
                if (try? item.resourceValues(forKeys: [.isDirectoryKey]))?.isDirectory == true {
                    if let files = manager.enumerator(at: item, includingPropertiesForKeys: nil) {
                        for case let file as URL in files where !file.hasDirectoryPath {
                            try TransferScratch.overwriteAndDelete(file, onScrubFailure: Self.reportScrubFailure)
                        }
                    }
                    if manager.fileExists(atPath: item.path) { try manager.removeItem(at: item) }
                } else {
                    try TransferScratch.overwriteAndDelete(item, onScrubFailure: Self.reportScrubFailure)
                }
            } catch {
                logger.error("tempFile leftover removal failed")
            }
        }
        if !leftovers.isEmpty { logger.info("tempFile purged \(leftovers.count, privacy: .public) leftovers") }
    }

    /// Unlinks the file and its private subfolder at once, so Quick Look, other apps and lock
    /// lose the path immediately; the zero overwrite follows on a background queue
    /// (`TransferScratch.overwriteAndDelete`). Never blocks the calling (often main) thread.
    private static func zeroAndDelete(_ url: URL, privateRoot: URL) {
        do {
            try TransferScratch.overwriteAndDelete(url, onScrubFailure: reportScrubFailure)
            let folder = url.deletingLastPathComponent()
            if folder.deletingLastPathComponent().standardizedFileURL == privateRoot.standardizedFileURL,
               FileManager.default.fileExists(atPath: folder.path) {
                try FileManager.default.removeItem(at: folder)
            }
        } catch {
            // The next lock, quit or launch purges the private folder again.
            Logger(subsystem: "com.vaultpass", category: "attachments").error("tempFile cleanup failed")
        }
    }

    private static let reportScrubFailure: @Sendable (Error) -> Void = { _ in
        Logger(subsystem: "com.vaultpass", category: "attachments").error("tempFile background overwrite failed")
    }
}
