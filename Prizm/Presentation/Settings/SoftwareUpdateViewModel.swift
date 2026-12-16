import Combine
import AppKit
import Foundation
import os.log

/// Drives "Check for Updates…": check, download and verify, then hand the verified app to
/// the user. Prizm is sandboxed and never replaces its running bundle, so the last step is
/// always the user's: quit Prizm and move the new copy into Applications. Homebrew installs
/// are pointed at `brew` instead, so Homebrew's record of the installed version stays right.
///
/// AppKit is imported only for the pasteboard (via `AppPasteboard`); SwiftUI has no API to
/// write to it on macOS.
@MainActor
final class SoftwareUpdateViewModel: ObservableObject {

    enum State: Equatable {
        case idle
        case checking
        case upToDate
        case noReleasePublished
        case available(AvailableUpdate)
        case downloading(AvailableUpdate)
        /// Downloaded and verified in a private temporary folder.
        case ready(AvailableUpdate, app: URL)
        /// Saved where the user chose; revealed in Finder.
        case saved(URL)
        case failed(String)
    }

    static let lastCheckKey = "prizm.lastUpdateCheck"

    @Published private(set) var state: State = .idle
    @Published private(set) var isSaving = false
    /// Why the last save failed; the verified download is kept for another try.
    @Published private(set) var saveError: String?
    let currentVersion: SemanticVersion

    /// Unsigned or ad-hoc builds can check and link to the release page, not download.
    var canDownload: Bool { service.canVerifyUpdates }

    var lastChecked: Date? { defaults.object(forKey: Self.lastCheckKey) as? Date }

    /// The release found by the last check, for the app menu title.
    var availableVersion: SemanticVersion? {
        switch state {
        case .available(let update), .downloading(let update), .ready(let update, _): update.version
        default: nil
        }
    }

    /// App layer: a save panel in a user-approved location (sandbox), and Finder reveal.
    var chooseDestination: ((String) -> URL?)?
    var reveal: ((URL) -> Void)?

    /// Set after the Homebrew command was copied, for the button's confirmation.
    @Published private(set) var copiedHomebrewCommand = false

    var installationSource: InstallationSource { service.installationSource }

    /// Homebrew installs, and installs the sandbox cannot identify, get the `brew` command.
    var showsHomebrewCommand: Bool { installationSource != .direct }

    /// The bundle of the running app, revealed beside the new copy when it sits in an
    /// Applications folder, so the user can drag one onto the other.
    private let runningApp: URL
    private let service: any SoftwareUpdateService
    private let defaults: UserDefaults
    private let now: () -> Date
    private var task: Task<Void, Never>?
    /// Identity of the newest task; older tasks may not change any state.
    private var taskID = 0
    /// The verified download this model owns until it is saved or discarded.
    private var preparedApp: URL?
    private let logger = Logger(subsystem: "com.prizm", category: "SoftwareUpdate")

    init(service: any SoftwareUpdateService, currentVersion: SemanticVersion,
         defaults: UserDefaults = AppDefaults.store, now: @escaping () -> Date = Date.init,
         runningApp: URL = Bundle.main.bundleURL) {
        self.service = service
        self.runningApp = runningApp
        self.currentVersion = currentVersion
        self.defaults = defaults
        self.now = now
    }

    /// Not a secret, so it goes to the shared pasteboard directly rather than through
    /// `SecretClipboard`, which would clear it again.
    func copyHomebrewCommand() {
        let pasteboard = AppPasteboard.general
        pasteboard.clearContents()
        copiedHomebrewCommand = pasteboard.setString(SoftwareUpdatePolicy.homebrewUpgradeCommand, forType: .string)
        if !copiedHomebrewCommand { logger.error("Copying the Homebrew command failed") }
    }

    /// `/Applications/X.app` or `~/Applications/X.app`, not a subfolder.
    static func isInApplicationsFolder(_ app: URL) -> Bool {
        let parent = app.standardizedFileURL.deletingLastPathComponent().path
        return parent == "/Applications" || parent == userApplicationsFolder
    }

    /// `~/Applications` of the real home folder. Inside the App Sandbox `NSHomeDirectory()`
    /// is the container, so the account's home comes from the user database.
    static var userApplicationsFolder: String {
        let home = getpwuid(getuid()).map { String(cString: $0.pointee.pw_dir) } ?? NSHomeDirectory()
        return URL(fileURLWithPath: home).appendingPathComponent("Applications").standardizedFileURL.path
    }

    /// The running app's `CFBundleShortVersionString`, or 0.0.0 when unreadable.
    static func runningVersion(_ bundle: Bundle = .main) -> SemanticVersion {
        (bundle.infoDictionary?["CFBundleShortVersionString"] as? String).flatMap(SemanticVersion.init)
            ?? SemanticVersion(major: 0, minor: 0, patch: 0)
    }

    private var isBusy: Bool {
        switch state {
        case .checking, .downloading: true
        default: false
        }
    }

    /// User-initiated check; failures are shown.
    func checkNow() {
        guard !isBusy, !isSaving else { return }
        check(userInitiated: true)
    }

    /// Daily background check; silent unless it finds a release. Never interrupts a
    /// download or a verified update waiting to be saved.
    func checkIfDue(enabled: Bool) {
        guard enabled, task == nil, SoftwareUpdatePolicy.isDue(lastCheck: lastChecked, now: now()) else { return }
        switch state {
        case .idle, .upToDate, .noReleasePublished, .failed: check(userInitiated: false)
        default: return
        }
    }

    /// Deletes temporary downloads an earlier run left behind (crash or forced quit).
    func removeLeftovers() {
        let service = service
        Task.detached { service.removeLeftovers() }
    }

    private func check(userInitiated: Bool) {
        let id = startTask()
        if userInitiated { state = .checking }
        let current = currentVersion
        task = Task { [service] in
            defer { finish(id) }
            do {
                let result = try await service.check(current: current)
                guard isCurrent(id) else { return }
                defaults.set(now(), forKey: Self.lastCheckKey)
                switch result {
                case .upToDate: if userInitiated { state = .upToDate }
                case .noReleasePublished: if userInitiated { state = .noReleasePublished }
                case .available(let update): state = .available(update)
                }
            } catch {
                // Superseded or cancelled: whoever replaced this task owns the state.
                guard isCurrent(id), !(error is CancellationError) else { return }
                logger.error("Update check failed: \(error.localizedDescription, privacy: .public)")
                if userInitiated { state = .failed(error.localizedDescription) }
            }
        }
    }

    func download() {
        guard case .available(let update) = state, canDownload else { return }
        let id = startTask()
        state = .downloading(update)
        let current = currentVersion
        task = Task { [service] in
            defer { finish(id) }
            do {
                let app = try await service.prepare(update, current: current)
                guard isCurrent(id) else {
                    // Nobody will save it: the prepared copy must not outlive this task.
                    discard(app)
                    return
                }
                preparedApp = app
                state = .ready(update, app: app)
            } catch {
                // Cancellation (including a cancelled URLSession task, which surfaces as a
                // network error) already reset the state in `cancel()`.
                guard isCurrent(id), !(error is CancellationError) else { return }
                logger.error("Update download failed: \(error.localizedDescription, privacy: .public)")
                state = .failed(error.localizedDescription)
            }
        }
    }

    func cancel() {
        guard case .downloading(let update) = state else { return }
        _ = startTask()
        state = .available(update)
    }

    /// Asks where to save the verified app, copies and re-verifies it, then reveals it.
    /// A failed save keeps the verified download so another location can be chosen.
    func saveAndReveal() {
        guard case .ready(_, let app) = state, !isSaving else { return }
        guard let destination = chooseDestination?("Prizm.app") else { return }
        let current = currentVersion
        // Set first: `startTask` keeps the prepared download only while a save is running.
        isSaving = true
        let id = startTask()
        task = Task { [service] in
            defer { finish(id) }
            do {
                // Copying a bundle is file I/O; keep it off the main actor.
                try await Task.detached { try service.save(app, to: destination, current: current) }.value
                // `save` removed the temporary folder.
                if preparedApp == app { preparedApp = nil }
                isSaving = false
                guard isCurrent(id) else { return }
                state = .saved(destination)
                // Installed copy first, new copy last, so the new one's window is in front.
                if Self.isInApplicationsFolder(runningApp), runningApp.standardizedFileURL != destination.standardizedFileURL {
                    reveal?(runningApp)
                }
                reveal?(destination)
            } catch {
                isSaving = false
                logger.error("Saving the update failed: \(error.localizedDescription, privacy: .public)")
                guard isCurrent(id) else { return }
                saveError = error.localizedDescription
            }
        }
    }

    // MARK: - Task ownership

    /// Cancels the running task, releases a prepared download that will no longer be
    /// saved, and returns the identity every later state change of the new task checks.
    private func startTask() -> Int {
        task?.cancel()
        task = nil
        taskID += 1
        saveError = nil
        if !isSaving, let preparedApp {
            self.preparedApp = nil
            discard(preparedApp)
        }
        return taskID
    }

    private func isCurrent(_ id: Int) -> Bool { id == taskID && !Task.isCancelled }

    private func finish(_ id: Int) {
        if id == taskID { task = nil }
    }

    private func discard(_ app: URL) {
        let service = service
        Task.detached { service.discard(app) }
    }
}
