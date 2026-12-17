import Foundation
import Observation
import os.log

// MARK: - AttachmentRowViewModel

/// ViewModel for a single attachment row in the vault item detail pane (task 7.1).
///
/// Manages Open, Quick Look, Save to Disk, Delete, and Retry Upload for one attachment.
///
/// - Security goal: decrypted bytes reach disk only (a) in a private temporary file owned by
///   `TempFileManaging` for Open and Quick Look, removed when the preview closes, on lock,
///   on quit and on the next launch, and (b) at a user-chosen path for Save, replaced
///   atomically so a failure leaves no partial file. Downloads arrive as a private scratch
///   file whose MAC was verified first; it is moved into place or shredded, never loaded
///   into memory whole (Constitution §III).
///
/// - Transfers report `transferProgress` and can be stopped with `cancelTransfer()`. A
///   cancelled or failed transfer writes nothing to disk.
///
/// - `attachment.isUploadIncomplete` drives the UI: when true, the row shows "Upload
///   incomplete" + Retry; otherwise it shows Open / Save / Delete.
///
/// - AppKit dependencies (`NSWorkspace`, `NSSavePanel`, `NSOpenPanel`) are injected as
///   closures from the App layer (`AppContainer`) to keep the Presentation layer free of
///   AppKit imports (Constitution §II).
@Observable
@MainActor
final class AttachmentRowViewModel {

    /// What the row is busy with, for the progress label.
    enum Activity: Equatable {
        case opening, previewing, saving, deleting, uploading

        var label: String {
            switch self {
            case .opening:    "Downloading to open…"
            case .previewing: "Downloading for Quick Look…"
            case .saving:     "Downloading to save…"
            case .deleting:   "Deleting…"
            case .uploading:  "Uploading…"
            }
        }
    }

    // MARK: - Injected

    private let cipherId:             String
    let attachment:                   Attachment       // accessed by view
    private let downloadUseCase:      any DownloadAttachmentUseCase
    private let deleteUseCase:        any DeleteAttachmentUseCase
    private let uploadUseCase:        any UploadAttachmentUseCase
    private let tempFileManager:      any TempFileManaging
    /// Injectable file-saver closure. Provided by AppContainer (defaults to NSSavePanel).
    private let fileSaver:            @MainActor (_ suggestedName: String) -> URL?
    /// Injectable file-picker for Retry. Provided by AppContainer (defaults to NSOpenPanel).
    private let retryFilePicker:      @MainActor () -> URL?
    /// Injectable file-opener closure. Provided by AppContainer (defaults to NSWorkspace.shared.open).
    private let fileOpener:           @MainActor (_ url: URL) -> Void

    private let logger = Logger(subsystem: "com.vaultpass", category: "attachments")

    /// Called after a successful delete or retry-upload so the parent view can refresh
    /// `itemSelection` and reflect the updated attachment list without waiting for a sync.
    var onAttachmentChanged: (() -> Void)? = nil

    // MARK: - State (observable)

    private(set) var isLoading:   Bool    = false
    private(set) var actionError: String? = nil
    private(set) var isRetrying:  Bool    = false
    private(set) var retryError:  String? = nil
    /// The running action, or nil when idle.
    private(set) var activity: Activity? = nil
    /// Transferred fraction (0...1) of the running download or upload; nil while preparing.
    private(set) var transferProgress: Double? = nil
    /// Plaintext copy shown by Quick Look. Bind it to `.quickLookPreview`; setting it to nil
    /// through `endPreview()` deletes the file.
    private(set) var previewURL: URL? = nil

    /// `true` while a cancellable transfer runs.
    var canCancel: Bool { transferTask != nil && activity != .deleting }

    private var transferTask: Task<Void, Never>? = nil
    @ObservationIgnored private nonisolated(unsafe) var lockObserver: NSObjectProtocol?

    // MARK: - Init

    init(
        cipherId:        String,
        attachment:      Attachment,
        downloadUseCase: any DownloadAttachmentUseCase,
        deleteUseCase:   any DeleteAttachmentUseCase,
        uploadUseCase:   any UploadAttachmentUseCase,
        tempFileManager: any TempFileManaging,
        fileSaver:       @escaping @MainActor (_ suggestedName: String) -> URL?,
        retryFilePicker: @escaping @MainActor () -> URL?,
        fileOpener:      @escaping @MainActor (_ url: URL) -> Void
    ) {
        self.cipherId        = cipherId
        self.attachment      = attachment
        self.downloadUseCase = downloadUseCase
        self.deleteUseCase   = deleteUseCase
        self.uploadUseCase   = uploadUseCase
        self.tempFileManager = tempFileManager
        self.fileSaver       = fileSaver
        self.retryFilePicker = retryFilePicker
        self.fileOpener      = fileOpener
        // Lock cancels any transfer; the temp file manager deletes the files themselves.
        lockObserver = NotificationCenter.default.addObserver(
            forName: .vaultDidLock, object: nil, queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated { self?.handleVaultLock() }
        }
    }

    deinit {
        if let lockObserver { NotificationCenter.default.removeObserver(lockObserver) }
    }

    // MARK: - Open (task 7.2b)

    /// Downloads, decrypts and hands a private temporary copy to the default app.
    func open() {
        startDownload(.opening) { [weak self] url in
            guard let self else { return }
            self.fileOpener(url)
            self.logger.info("open: opened attachment")
        }
    }

    // MARK: - Quick Look

    /// Downloads, decrypts and shows the file in Quick Look. The copy is removed in `endPreview()`.
    func preview() {
        startDownload(.previewing) { [weak self] url in
            self?.previewURL = url
        }
    }

    /// Call when Quick Look closes (the `.quickLookPreview` binding is set to nil).
    func endPreview() {
        guard let url = previewURL else { return }
        previewURL = nil
        tempFileManager.remove(url: url)
    }

    // MARK: - Save to Disk (task 7.3)

    func saveToDisk() {
        guard !isLoading, let saveURL = fileSaver(attachment.fileName) else { return }
        begin(.saving)
        let relay = makeRelay()
        transferTask = Task { [weak self] in
            guard let self else { return }
            do {
                let file = try await self.downloadUseCase.executeToFile(cipherId: self.cipherId,
                                                                        attachment: self.attachment,
                                                                        progress: relay.handler)
                defer { self.discard(file) }
                try Task.checkCancellation()
                try await TempFileWriter.export(file.url, to: saveURL)
                self.logger.info("saveToDisk: saved attachment")
            } catch {
                self.report(error, verb: "save")
            }
            self.finish()
        }
    }

    // MARK: - Delete (task 7.4)

    func delete() {
        guard !isLoading else { return }
        begin(.deleting)
        transferTask = Task { [weak self] in
            guard let self else { return }
            do {
                try await self.deleteUseCase.execute(cipherId: self.cipherId, attachmentId: self.attachment.id)
                self.logger.info("delete: removed attachment")
                self.onAttachmentChanged?()
            } catch {
                self.actionError = "Could not delete attachment: \(error.localizedDescription)"
                self.logger.error("delete failed")
            }
            self.finish()
        }
    }

    // MARK: - Retry Upload (task 6d.2)

    func retryUpload() {
        guard !isRetrying, attachment.isUploadIncomplete else { return }
        guard let fileURL = retryFilePicker() else { return }
        let size = (try? fileURL.resourceValues(forKeys: [.fileSizeKey]))?.fileSize ?? 0
        guard size <= AttachmentLimits.maximumBytes else {
            retryError = AttachmentLimits.tooLargeMessage(bytes: size)
            return
        }
        guard FileManager.default.isReadableFile(atPath: fileURL.path) else {
            retryError = "Could not read file."
            return
        }
        isRetrying  = true
        retryError  = nil
        begin(.uploading)
        let relay = makeRelay()
        transferTask = Task { [weak self] in
            guard let self else { return }
            // Upload the replacement first and remove the incomplete record only afterwards, so
            // a failed or cancelled upload leaves the row (and its Retry button) in place and
            // the user's file can simply be picked again. Whenever the server changed, the
            // parent refreshes, whatever happened next.
            var serverChanged = false
            do {
                _ = try await self.uploadUseCase.execute(cipherId: self.cipherId,
                                                         fileName: self.attachment.fileName,
                                                         fileURL: fileURL, progress: relay.handler)
                serverChanged = true
                do {
                    try await self.deleteUseCase.execute(cipherId: self.cipherId, attachmentId: self.attachment.id)
                    self.logger.info("retryUpload: succeeded")
                } catch {
                    self.retryError = "The file was uploaded, but the incomplete copy could not be removed. Delete it from the item. \(error.localizedDescription)"
                    self.logger.error("retryUpload: removing the incomplete record failed")
                }
            } catch is CancellationError {
                self.logger.info("retryUpload: cancelled; nothing changed")
            } catch {
                self.retryError = "Retry failed: \(error.localizedDescription). Nothing was changed; try again."
                self.logger.error("retryUpload failed")
            }
            if serverChanged { self.onAttachmentChanged?() }
            self.isRetrying = false
            self.finish()
        }
    }

    // MARK: - Cancel

    /// Stops the running download or upload. Nothing is written to disk for a cancelled
    /// download; a cancelled upload is rolled back by the Data layer.
    func cancelTransfer() {
        guard canCancel else { return }
        transferTask?.cancel()
    }

    /// Vault lock: stop transfers and drop the preview reference (its file is removed by
    /// the temp file manager's own lock handler).
    func handleVaultLock() {
        transferTask?.cancel()
        previewURL = nil
    }

    // MARK: - Private helpers

    private func startDownload(_ activity: Activity, deliver: @escaping @MainActor (URL) -> Void) {
        guard !isLoading else { return }
        begin(activity)
        let relay = makeRelay()
        transferTask = Task { [weak self] in
            guard let self else { return }
            do {
                let file = try await self.downloadUseCase.executeToFile(cipherId: self.cipherId,
                                                                        attachment: self.attachment,
                                                                        progress: relay.handler)
                guard !Task.isCancelled else {
                    self.discard(file)
                    throw CancellationError()
                }
                // Moved, not copied: the plaintext stays in one private file.
                let url = try await self.tempFileManager.adopt(file, named: self.attachment.fileName)
                // Cancelled or locked while writing: remove the copy instead of showing it.
                guard !Task.isCancelled else {
                    self.tempFileManager.remove(url: url)
                    throw CancellationError()
                }
                deliver(url)
            } catch {
                self.report(error, verb: "open")
            }
            self.finish()
        }
    }

    /// Shreds a decrypted scratch file that was not handed on. Logged on failure; the
    /// scratch folder is purged again on lock, quit and launch.
    private func discard(_ file: DecryptedFile) {
        let logger = self.logger
        Task {
            do { try await TransferScratch.standard.shredInBackground(file.url) }
            catch { logger.error("decrypted scratch file could not be removed") }
        }
    }

    private func begin(_ activity: Activity) {
        isLoading = true
        actionError = nil
        transferProgress = nil
        self.activity = activity
    }

    private func finish() {
        isLoading = false
        activity = nil
        transferProgress = nil
        transferTask = nil
    }

    private func makeRelay() -> ProgressRelay {
        ProgressRelay { [weak self] value in
            guard let self, self.isLoading else { return }
            self.transferProgress = max(self.transferProgress ?? 0, value)
        }
    }

    private func report(_ error: Error, verb: String) {
        if error is CancellationError || (error as? URLError)?.code == .cancelled { return }
        actionError = "Could not \(verb) file: \(error.localizedDescription)"
        logger.error("\(verb, privacy: .public) failed")
    }
}
