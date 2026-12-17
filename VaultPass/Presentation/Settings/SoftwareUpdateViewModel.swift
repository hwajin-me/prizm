#if !APP_STORE
import Combine
import AppKit
import Foundation
import os.log

/// Drives "Check for Updates…": check, download and verify, then install and relaunch.
/// Installing in place needs write access to the folder holding VaultPass, which the App Sandbox
/// grants only through an open panel; without it the verified copy is saved where the user
/// chooses and moved by hand. Homebrew installs are pointed at `brew` instead, so Homebrew's
/// record of the installed version stays right.
///
/// AppKit is imported for the pasteboard (via `AppPasteboard`), the folder-access open panel
/// and quitting for the relaunch; SwiftUI has no API for any of them on macOS.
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
        /// Installed in place of the running app; shown only if the relaunch did not happen.
        case installed(AvailableUpdate, URL)
        case failed(String)
    }

    /// Time of the last successful check.
    static let lastCheckKey = "vaultpass.lastUpdateCheck"
    static let lastFailedCheckKey = "vaultpass.lastUpdateCheckFailure"
    static let failedChecksKey = "vaultpass.updateCheckFailures"
    static let retryAfterKey = "vaultpass.updateCheckRetryAfter"
    static let includePrereleasesKey = "vaultpass.updateIncludePrereleases"

    @Published private(set) var state: State = .idle
    @Published private(set) var isSaving = false
    @Published private(set) var isInstalling = false
    /// Why the last save failed; the verified download is kept for another try.
    @Published private(set) var saveError: String?
    /// Why installing in place failed; saving remains the way to finish.
    @Published private(set) var installError: String?
    /// Downloaded fraction while downloading, when the size is known.
    @Published private(set) var downloadProgress: Double?
    /// Offer pre-releases too. Off by default; stored on this Mac only.
    @Published var includePrereleases: Bool {
        didSet { defaults.set(includePrereleases, forKey: Self.includePrereleasesKey) }
    }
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
    /// Asks the user to grant the folder holding VaultPass; returns the chosen folder.
    /// Defaults to `askForFolderAccess`; tests replace it.
    var requestFolderAccess: ((URL) -> URL?)?
    /// Quits after the relaunch helper is waiting. Defaults to quitting the app; tests replace it.
    var terminate: () -> Void

    /// Signed builds not installed by Homebrew can replace themselves.
    var canInstallInPlace: Bool { canDownload && installationSource != .homebrew }

    /// When the next automatic check may run (daily, backing off after failures).
    var schedule: UpdateCheckSchedule {
        UpdateCheckSchedule(lastSuccess: lastChecked,
                            lastFailure: defaults.object(forKey: Self.lastFailedCheckKey) as? Date,
                            consecutiveFailures: defaults.integer(forKey: Self.failedChecksKey),
                            retryAfter: defaults.object(forKey: Self.retryAfterKey) as? Date)
    }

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
    private let logger = Logger(subsystem: "com.vaultpass", category: "SoftwareUpdate")

    init(service: any SoftwareUpdateService, currentVersion: SemanticVersion,
         defaults: UserDefaults = AppDefaults.store, now: @escaping () -> Date = Date.init,
         runningApp: URL = Bundle.main.bundleURL) {
        self.service = service
        self.runningApp = runningApp
        self.currentVersion = currentVersion
        self.defaults = defaults
        self.now = now
        self.includePrereleases = defaults.bool(forKey: Self.includePrereleasesKey)
        // Formed here, on the main actor, like the App layer's panel closures.
        self.requestFolderAccess = { Self.askForFolderAccess($0) }
        self.terminate = { NSApplication.shared.terminate(nil) }
    }

    /// The sandbox lets VaultPass write only where the user pointed it, so replacing itself needs
    /// the folder that contains it chosen in an open panel.
    static func askForFolderAccess(_ folder: URL) -> URL? {
        let panel = NSOpenPanel()
        panel.title = "Allow VaultPass to Update Itself"
        panel.message = "Choose the folder that contains VaultPass, then click Allow. VaultPass replaces only its own app there; the previous version goes to the Trash."
        panel.prompt = "Allow"
        panel.directoryURL = folder
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.allowsMultipleSelection = false
        panel.canCreateDirectories = false
        NSApp.activate()
        return panel.runModal() == .OK ? panel.url : nil
    }

    private func store(_ schedule: UpdateCheckSchedule) {
        func set(_ value: Any?, _ key: String) {
            if let value { defaults.set(value, forKey: key) } else { defaults.removeObject(forKey: key) }
        }
        set(schedule.lastSuccess, Self.lastCheckKey)
        set(schedule.lastFailure, Self.lastFailedCheckKey)
        set(schedule.consecutiveFailures == 0 ? nil : schedule.consecutiveFailures, Self.failedChecksKey)
        set(schedule.retryAfter, Self.retryAfterKey)
    }

    /// The rate-limit deadline an error carries, if any.
    static func retryDeadline(of error: Error) -> Date? {
        if case .rateLimited(let until)? = error as? UpdateError { return until }
        return nil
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
        (bundle.infoDictionary?["CFBundleShortVersionString"] as? String).flatMap { SemanticVersion($0) }
            ?? SemanticVersion(major: 0, minor: 0, patch: 0)
    }

    private var isBusy: Bool {
        switch state {
        case .checking, .downloading: true
        default: isInstalling
        }
    }

    /// User-initiated check; failures are shown.
    func checkNow() {
        guard !isBusy, !isSaving else { return }
        check(userInitiated: true)
    }

    /// Daily background check; silent unless it finds a release. Never interrupts a
    /// download or a verified update waiting to be saved. After failures it backs off
    /// (1 h, 2 h, … 24 h) and it never runs before a rate-limit deadline.
    func checkIfDue(enabled: Bool) {
        guard enabled, task == nil, schedule.isDue(now: now()) else { return }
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
        let includePrereleases = includePrereleases
        task = Task { [service] in
            defer { finish(id) }
            do {
                let result = try await service.check(current: current, includePrereleases: includePrereleases)
                guard isCurrent(id) else { return }
                var schedule = self.schedule
                schedule.recordSuccess(at: now())
                store(schedule)
                switch result {
                case .upToDate: if userInitiated { state = .upToDate }
                case .noReleasePublished: if userInitiated { state = .noReleasePublished }
                case .available(let update): state = .available(update)
                }
            } catch {
                // Superseded or cancelled: whoever replaced this task owns the state.
                guard isCurrent(id), !(error is CancellationError) else { return }
                logger.error("Update check failed: \(error.localizedDescription, privacy: .public)")
                // Recorded for manual checks too, so the background schedule backs off.
                var schedule = self.schedule
                schedule.recordFailure(at: now(), retryAfter: Self.retryDeadline(of: error))
                store(schedule)
                if userInitiated { state = .failed(error.localizedDescription) }
            }
        }
    }

    func download() {
        guard case .available(let update) = state, canDownload else { return }
        let id = startTask()
        state = .downloading(update)
        downloadProgress = nil
        let current = currentVersion
        // Called on URLSession's queue; hops to the main actor and ignores superseded tasks.
        let progress: @Sendable (Double) -> Void = { [weak self] fraction in
            Task { @MainActor in
                guard let self, self.taskID == id else { return }
                self.downloadProgress = fraction
            }
        }
        task = Task { [service] in
            defer { finish(id) }
            do {
                let app = try await service.prepare(update, current: current, progress: progress)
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
        guard let destination = chooseDestination?("VaultPass.app") else { return }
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

    /// Replaces the running app with the verified download and relaunches it. When the sandbox
    /// refuses the folder, asks once for access to it; if that is declined or still refused,
    /// the error is shown and "Save New Version…" remains the way to finish.
    func installAndRelaunch() {
        guard case .ready(let update, let app) = state, !isSaving, !isInstalling, canInstallInPlace else { return }
        let current = currentVersion
        // Set first: `startTask` keeps the prepared download only while an install is running.
        isInstalling = true
        let id = startTask()
        task = Task { [service] in
            defer { finish(id) }
            do {
                let installed: URL
                do {
                    // Copying and verifying a bundle is file I/O; keep it off the main actor.
                    installed = try await Task.detached { try service.install(app, current: current) }.value
                } catch UpdateError.installLocationNotWritable {
                    let folder = runningApp.deletingLastPathComponent()
                    guard isCurrent(id), let granted = requestFolderAccess?(folder),
                          granted.standardizedFileURL.resolvingSymlinksInPath().path
                            == folder.standardizedFileURL.resolvingSymlinksInPath().path else {
                        throw UpdateError.installLocationNotWritable
                    }
                    installed = try await Task.detached { try service.install(app, current: current) }.value
                }
                // `install` removed the temporary folder.
                if preparedApp == app { preparedApp = nil }
                isInstalling = false
                state = .installed(update, installed)
                do {
                    try service.relaunch(installed)
                    terminate()
                } catch {
                    logger.error("Relaunching after the update failed: \(error.localizedDescription, privacy: .public)")
                    installError = error.localizedDescription
                }
            } catch {
                isInstalling = false
                logger.error("Installing the update failed: \(error.localizedDescription, privacy: .public)")
                guard isCurrent(id) else { return }
                installError = error.localizedDescription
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
        installError = nil
        if !isSaving, !isInstalling, let preparedApp {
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

#endif
