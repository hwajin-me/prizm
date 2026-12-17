#if !APP_STORE
import XCTest
@testable import VaultPass

/// Scripted update service; never touches the network or the file system.
private final class MockUpdateService: SoftwareUpdateService, @unchecked Sendable {
    private let lock = NSLock()
    var canVerifyUpdates = true
    var installationSource: InstallationSource = .direct
    private var _checkResult: Result<UpdateCheckResult, Error> = .success(.upToDate)
    private var _prepareResult: Result<URL, Error> = .success(URL(fileURLWithPath: "/nonexistent/Unpacked/VaultPass.app"))
    private var _saveError: Error?
    private(set) var checks = 0
    private(set) var saves: [URL] = []

    var checkResult: Result<UpdateCheckResult, Error> {
        get { lock.withLock { _checkResult } } set { lock.withLock { _checkResult = newValue } }
    }
    var prepareResult: Result<URL, Error> {
        get { lock.withLock { _prepareResult } } set { lock.withLock { _prepareResult = newValue } }
    }
    var saveError: Error? {
        get { lock.withLock { _saveError } } set { lock.withLock { _saveError = newValue } }
    }

    private(set) var prereleaseChecks = 0
    func check(current: SemanticVersion, includePrereleases: Bool) async throws -> UpdateCheckResult {
        lock.withLock {
            checks += 1
            if includePrereleases { prereleaseChecks += 1 }
        }
        return try checkResult.get()
    }

    /// Results of successive `install` calls; empty means success.
    private var _installResults: [Result<URL, Error>] = []
    private var _installs = 0
    private var _relaunched: [URL] = []
    var relaunchError: Error?
    var installs: Int { lock.withLock { _installs } }
    var relaunched: [URL] { lock.withLock { _relaunched } }
    func scriptInstalls(_ results: [Result<URL, Error>]) { lock.withLock { _installResults = results } }

    func install(_ verifiedApp: URL, current: SemanticVersion) throws -> URL {
        let next: Result<URL, Error>? = lock.withLock {
            _installs += 1
            return _installResults.isEmpty ? nil : _installResults.removeFirst()
        }
        return try next?.get() ?? URL(fileURLWithPath: "/Applications/VaultPass.app")
    }

    func relaunch(_ app: URL) throws {
        if let relaunchError = lock.withLock({ self.relaunchError }) { throw relaunchError }
        lock.withLock { _relaunched.append(app) }
    }

    func prepare(_ update: AvailableUpdate, current: SemanticVersion,
                 progress: @escaping @Sendable (Double) -> Void) async throws -> URL {
        progress(0.5)
        guard let (delay, result) = nextStep() else { return try prepareResult.get() }
        let milliseconds = Int(delay / .milliseconds(1))
        await withCheckedContinuation { (done: CheckedContinuation<Void, Never>) in
            DispatchQueue.global().asyncAfter(deadline: .now() + .milliseconds(milliseconds)) { done.resume() }
        }
        return try result.get()
    }

    func save(_ verifiedApp: URL, to destination: URL, current: SemanticVersion) throws {
        if let saveError { throw saveError }
        lock.withLock { saves.append(destination) }
    }

    private var _discarded: [URL] = []
    var discarded: [URL] { lock.withLock { _discarded } }
    func discard(_ preparedApp: URL) { lock.withLock { _discarded.append(preparedApp) } }
    func removeLeftovers() {}

    /// Results for successive `prepare` calls, each delivered after its delay and
    /// deliberately ignoring cancellation, like a download that finishes anyway.
    private var _scripted: [(Duration, Result<URL, Error>)] = []
    func script(_ steps: [(Duration, Result<URL, Error>)]) { lock.withLock { _scripted = steps } }
    func nextStep() -> (Duration, Result<URL, Error>)? {
        lock.withLock { _scripted.isEmpty ? nil : _scripted.removeFirst() }
    }
}

@MainActor
final class SoftwareUpdateViewModelTests: XCTestCase {
    private let current = SemanticVersion(major: 1, minor: 0, patch: 0)
    private let update = AvailableUpdate(version: SemanticVersion(major: 1, minor: 1, patch: 0), notes: "Fixes",
                                         archiveURL: URL(string: "https://github.com/a/VaultPass-1.1.0.zip")!,
                                         archiveSize: 10, releasePage: URL(string: "https://github.com/a/releases/tag/v1.1.0"))

    private func waitUntil(_ condition: @escaping () -> Bool, file: StaticString = #filePath, line: UInt = #line) async {
        for _ in 0..<200 where !condition() { try? await Task.sleep(for: .milliseconds(5)) }
        XCTAssertTrue(condition(), "condition not reached", file: file, line: line)
    }

    func testManualCheckReportsUpToDateAndRecordsTime() async {
        let service = MockUpdateService()
        let defaults = AppDefaults.ephemeral()
        let model = SoftwareUpdateViewModel(service: service, currentVersion: current, defaults: defaults)
        model.checkNow()
        XCTAssertEqual(model.state, .checking)
        await waitUntil { model.state == .upToDate }
        XCTAssertNotNil(defaults.object(forKey: SoftwareUpdateViewModel.lastCheckKey))
    }

    func testNoPublishedReleaseIsNotAnError() async {
        let service = MockUpdateService()
        service.checkResult = .success(.noReleasePublished)
        let model = SoftwareUpdateViewModel(service: service, currentVersion: current, defaults: AppDefaults.ephemeral())
        model.checkNow()
        await waitUntil { model.state == .noReleasePublished }
    }

    func testManualCheckFailureIsShown() async {
        let service = MockUpdateService()
        service.checkResult = .failure(UpdateError.network)
        let model = SoftwareUpdateViewModel(service: service, currentVersion: current, defaults: AppDefaults.ephemeral())
        model.checkNow()
        await waitUntil { model.state == .failed(UpdateError.network.localizedDescription) }
    }

    func testDailyCheckIsSilentAndRespectsScheduleAndToggle() async {
        let service = MockUpdateService()
        service.checkResult = .failure(UpdateError.network)
        let defaults = AppDefaults.ephemeral()
        let now = Date()
        let model = SoftwareUpdateViewModel(service: service, currentVersion: current, defaults: defaults, now: { now })
        model.checkIfDue(enabled: false)
        XCTAssertEqual(service.checks, 0)
        model.checkIfDue(enabled: true)
        await waitUntil { service.checks == 1 }
        try? await Task.sleep(for: .milliseconds(20))
        XCTAssertEqual(model.state, .idle, "background failures stay quiet")

        defaults.set(now, forKey: SoftwareUpdateViewModel.lastCheckKey)
        model.checkIfDue(enabled: true)
        try? await Task.sleep(for: .milliseconds(20))
        XCTAssertEqual(service.checks, 1, "not due again within a day")
    }

    func testDailyCheckSurfacesAvailableRelease() async {
        let service = MockUpdateService()
        service.checkResult = .success(.available(update))
        let model = SoftwareUpdateViewModel(service: service, currentVersion: current, defaults: AppDefaults.ephemeral())
        model.checkIfDue(enabled: true)
        await waitUntil { model.availableVersion == self.update.version }
    }

    func testDownloadThenSaveRevealsVerifiedCopy() async {
        let service = MockUpdateService()
        service.checkResult = .success(.available(update))
        let model = SoftwareUpdateViewModel(service: service, currentVersion: current, defaults: AppDefaults.ephemeral())
        let destination = FileManager.default.temporaryDirectory.appendingPathComponent("VaultPass-\(UUID().uuidString).app")
        var revealed: URL?
        model.chooseDestination = { _ in destination }
        model.reveal = { revealed = $0 }
        model.checkNow()
        await waitUntil { model.state == .available(self.update) }
        model.download()
        await waitUntil { if case .ready = model.state { true } else { false } }
        model.saveAndReveal()
        await waitUntil { model.state == .saved(destination) }
        XCTAssertEqual(service.saves, [destination])
        XCTAssertEqual(revealed, destination)
    }

    func testCancelledSavePanelKeepsVerifiedDownload() async {
        let service = MockUpdateService()
        service.checkResult = .success(.available(update))
        let model = SoftwareUpdateViewModel(service: service, currentVersion: current, defaults: AppDefaults.ephemeral())
        model.chooseDestination = { _ in nil }
        model.checkNow()
        await waitUntil { model.state == .available(self.update) }
        model.download()
        await waitUntil { if case .ready = model.state { true } else { false } }
        model.saveAndReveal()
        guard case .ready = model.state else { return XCTFail("cancelling the panel must keep the download") }
        XCTAssertTrue(service.saves.isEmpty)
    }

    func testVerificationFailureIsShown() async {
        let service = MockUpdateService()
        service.checkResult = .success(.available(update))
        service.prepareResult = .failure(UpdateError.signatureInvalid)
        let model = SoftwareUpdateViewModel(service: service, currentVersion: current, defaults: AppDefaults.ephemeral())
        model.checkNow()
        await waitUntil { model.state == .available(self.update) }
        model.download()
        await waitUntil { model.state == .failed(UpdateError.signatureInvalid.localizedDescription) }
    }

    func testUnsignedBuildDoesNotDownload() async {
        let service = MockUpdateService()
        service.canVerifyUpdates = false
        service.checkResult = .success(.available(update))
        let model = SoftwareUpdateViewModel(service: service, currentVersion: current, defaults: AppDefaults.ephemeral())
        model.checkNow()
        await waitUntil { model.state == .available(self.update) }
        XCTAssertFalse(model.canDownload)
        model.download()
        XCTAssertEqual(model.state, .available(update))
    }

    private func readyModel(_ service: MockUpdateService) async -> SoftwareUpdateViewModel {
        service.checkResult = .success(.available(update))
        let model = SoftwareUpdateViewModel(service: service, currentVersion: current, defaults: AppDefaults.ephemeral())
        model.checkNow()
        await waitUntil { model.state == .available(self.update) }
        return model
    }

    func testCancelThenRetryIsNotOverwrittenByOldTask() async {
        let service = MockUpdateService()
        let first = URL(fileURLWithPath: "/nonexistent/first/Unpacked/VaultPass.app")
        let second = URL(fileURLWithPath: "/nonexistent/second/Unpacked/VaultPass.app")
        service.script([(.milliseconds(80), .failure(UpdateError.network)), (.milliseconds(10), .success(second))])
        let model = await readyModel(service)
        model.download()
        model.cancel()
        XCTAssertEqual(model.state, .available(update))
        model.download()
        await waitUntil { model.state == .ready(self.update, app: second) }
        try? await Task.sleep(for: .milliseconds(120))
        XCTAssertEqual(model.state, .ready(update, app: second), "the cancelled task's late failure must not win")
        XCTAssertFalse(service.discarded.contains(first))
    }

    func testDownloadFinishingAfterCancelIsDiscarded() async {
        let service = MockUpdateService()
        let late = URL(fileURLWithPath: "/nonexistent/late/Unpacked/VaultPass.app")
        service.script([(.milliseconds(40), .success(late))])
        let model = await readyModel(service)
        model.download()
        model.cancel()
        await waitUntil { service.discarded == [late] }
        XCTAssertEqual(model.state, .available(update))
    }

    func testNewCheckDiscardsUnsavedDownload() async {
        let service = MockUpdateService()
        let app = URL(fileURLWithPath: "/nonexistent/kept/Unpacked/VaultPass.app")
        service.prepareResult = .success(app)
        let model = await readyModel(service)
        model.download()
        await waitUntil { model.state == .ready(self.update, app: app) }
        model.checkNow()
        await waitUntil { service.discarded == [app] }
    }

    func testFailedSaveKeepsDownloadForAnotherTry() async {
        let service = MockUpdateService()
        service.saveError = UpdateError.replaceFailed
        let model = await readyModel(service)
        model.chooseDestination = { _ in URL(fileURLWithPath: "/nonexistent/VaultPass.app") }
        model.download()
        await waitUntil { if case .ready = model.state { true } else { false } }
        model.saveAndReveal()
        await waitUntil { model.saveError == UpdateError.replaceFailed.localizedDescription }
        guard case .ready = model.state else { return XCTFail("the verified download must be kept") }
        XCTAssertFalse(model.isSaving)
        XCTAssertTrue(service.discarded.isEmpty)
    }
    // MARK: - Homebrew and install hand-off

    func testInstallationSourceComesFromTheService() {
        let service = MockUpdateService()
        service.installationSource = .homebrew
        let model = SoftwareUpdateViewModel(service: service, currentVersion: current, defaults: AppDefaults.ephemeral())
        XCTAssertEqual(model.installationSource, .homebrew)
        XCTAssertTrue(model.showsHomebrewCommand)
        service.installationSource = .unknown
        XCTAssertTrue(SoftwareUpdateViewModel(service: service, currentVersion: current,
                                              defaults: AppDefaults.ephemeral()).showsHomebrewCommand)
        service.installationSource = .direct
        XCTAssertFalse(SoftwareUpdateViewModel(service: service, currentVersion: current,
                                               defaults: AppDefaults.ephemeral()).showsHomebrewCommand)
    }

    func testCopyHomebrewCommandUsesTheAppPasteboard() {
        let model = SoftwareUpdateViewModel(service: MockUpdateService(), currentVersion: current,
                                            defaults: AppDefaults.ephemeral())
        XCTAssertFalse(model.copiedHomebrewCommand)
        model.copyHomebrewCommand()
        XCTAssertEqual(AppPasteboard.general.string(forType: .string), SoftwareUpdatePolicy.homebrewUpgradeCommand)
        XCTAssertTrue(model.copiedHomebrewCommand)
    }

    func testSavedCopyIsRevealedNextToTheInstalledApp() async {
        let service = MockUpdateService()
        service.checkResult = .success(.available(update))
        let installed = URL(fileURLWithPath: "/Applications/VaultPass.app")
        let model = SoftwareUpdateViewModel(service: service, currentVersion: current, defaults: AppDefaults.ephemeral(),
                                            runningApp: installed)
        let destination = FileManager.default.temporaryDirectory.appendingPathComponent("VaultPass-\(UUID().uuidString).app")
        var revealed: [URL] = []
        model.chooseDestination = { _ in destination }
        model.reveal = { revealed.append($0) }
        model.checkNow()
        await waitUntil { model.state == .available(self.update) }
        model.download()
        await waitUntil { if case .ready = model.state { true } else { false } }
        model.saveAndReveal()
        await waitUntil { model.state == .saved(destination) }
        // The installed copy first, then the new one, so the new one is in front for the drag.
        XCTAssertEqual(revealed, [installed, destination])
    }

    // MARK: - Install and relaunch

    /// A model whose download is verified and ready to install, running from
    /// `/Applications/VaultPass.app` (injected, not the test host's bundle). Named apart from
    /// `readyModel(_:)` above, which stops at `.available`: with a shared name, overload
    /// resolution picked that one (no defaulted argument) and these tests never downloaded.
    private func downloadedModel(_ service: MockUpdateService, defaults: UserDefaults = AppDefaults.ephemeral())
        async -> SoftwareUpdateViewModel {
        service.checkResult = .success(.available(update))
        let model = SoftwareUpdateViewModel(service: service, currentVersion: current, defaults: defaults,
                                            runningApp: URL(fileURLWithPath: "/Applications/VaultPass.app"))
        model.requestFolderAccess = { _ in XCTFail("no folder access expected"); return nil }
        model.terminate = { XCTFail("no quit expected") }
        model.checkNow()
        await waitUntil { model.state == .available(self.update) }
        model.download()
        await waitUntil { if case .ready = model.state { true } else { false } }
        return model
    }

    func testInstallReplacesThenRelaunchesAndQuits() async {
        let service = MockUpdateService()
        let model = await downloadedModel(service)
        var quit = 0
        model.terminate = { quit += 1 }
        model.installAndRelaunch()
        let installed = URL(fileURLWithPath: "/Applications/VaultPass.app")
        await waitUntil { model.state == .installed(self.update, installed) }
        await waitUntil { quit == 1 }
        XCTAssertEqual(service.relaunched, [installed], "the helper is started before quitting")
        XCTAssertTrue(service.discarded.isEmpty, "the installed download is not discarded")
    }

    func testUnwritableFolderAsksOnceForAccessAndRetries() async {
        let service = MockUpdateService()
        service.scriptInstalls([.failure(UpdateError.installLocationNotWritable)])
        let model = await downloadedModel(service)
        var asked: [URL] = []
        model.requestFolderAccess = { folder in asked.append(folder); return folder }
        var quit = 0
        model.terminate = { quit += 1 }
        model.installAndRelaunch()
        await waitUntil { quit == 1 }
        XCTAssertEqual(asked.map(\.path), ["/Applications"], "the folder holding the running app")
        XCTAssertEqual(service.installs, 2)
    }

    func testDeclinedAccessFallsBackToSavingWithAMessage() async {
        let service = MockUpdateService()
        service.scriptInstalls([.failure(UpdateError.installLocationNotWritable)])
        let model = await downloadedModel(service)
        model.requestFolderAccess = { _ in nil }
        model.installAndRelaunch()
        await waitUntil { model.installError == UpdateError.installLocationNotWritable.localizedDescription }
        XCTAssertFalse(model.isInstalling)
        guard case .ready = model.state else { return XCTFail("the verified download stays ready for saving") }
        XCTAssertEqual(service.installs, 1)
        XCTAssertTrue(service.discarded.isEmpty)
    }

    func testFailedRelaunchLeavesInstalledStateWithAMessage() async {
        let service = MockUpdateService()
        service.relaunchError = UpdateError.relaunchFailed
        let model = await downloadedModel(service)
        model.installAndRelaunch()
        await waitUntil { model.installError == UpdateError.relaunchFailed.localizedDescription }
        guard case .installed = model.state else { return XCTFail("installed even though it did not relaunch") }
    }

    func testHomebrewCopiesAreNotReplacedInPlace() async {
        let service = MockUpdateService()
        service.installationSource = .homebrew
        let model = await downloadedModel(service)
        XCTAssertFalse(model.canInstallInPlace)
        model.installAndRelaunch()
        try? await Task.sleep(for: .milliseconds(20))
        XCTAssertEqual(service.installs, 0)
        XCTAssertTrue(model.showsHomebrewCommand)
    }

    func testDownloadReportsProgress() async {
        let service = MockUpdateService()
        let model = await downloadedModel(service)
        XCTAssertNotNil(model)
        // The mock reports half way before finishing; the value lands on the main actor.
        await waitUntil { model.downloadProgress == 0.5 }
    }

    // MARK: - Scheduling

    func testFailedChecksBackOffAndRateLimitsWait() async {
        let service = MockUpdateService()
        let defaults = AppDefaults.ephemeral()
        let start = Date(timeIntervalSince1970: 1_000_000)
        var now = start
        let model = SoftwareUpdateViewModel(service: service, currentVersion: current, defaults: defaults, now: { now })
        service.checkResult = .failure(UpdateError.network)
        model.checkIfDue(enabled: true)
        await waitUntil { service.checks == 1 }
        await waitUntil { model.schedule.consecutiveFailures == 1 }

        now = start.addingTimeInterval(30 * 60)
        model.checkIfDue(enabled: true)
        try? await Task.sleep(for: .milliseconds(20))
        XCTAssertEqual(service.checks, 1, "no hourly retry hammering: wait the back-off first")

        now = start.addingTimeInterval(61 * 60)
        let reset = now.addingTimeInterval(3 * 60 * 60)
        service.checkResult = .failure(UpdateError.rateLimited(until: reset))
        model.checkIfDue(enabled: true)
        await waitUntil { service.checks == 2 }
        await waitUntil { model.schedule.retryAfter == reset }

        now = start.addingTimeInterval(61 * 60 + 2 * 60 * 60 + 60)  // back-off over, deadline not
        model.checkIfDue(enabled: true)
        try? await Task.sleep(for: .milliseconds(20))
        XCTAssertEqual(service.checks, 2, "never before the rate-limit deadline")

        now = reset.addingTimeInterval(60)
        service.checkResult = .success(.upToDate)
        model.checkIfDue(enabled: true)
        await waitUntil { service.checks == 3 }
        await waitUntil { model.schedule.consecutiveFailures == 0 }
        XCTAssertNil(model.schedule.retryAfter)
    }

    func testPrereleaseOptInIsPassedToTheCheckAndStored() async {
        let service = MockUpdateService()
        let defaults = AppDefaults.ephemeral()
        let model = SoftwareUpdateViewModel(service: service, currentVersion: current, defaults: defaults)
        XCTAssertFalse(model.includePrereleases, "off by default")
        model.includePrereleases = true
        model.checkNow()
        await waitUntil { service.prereleaseChecks == 1 }
        let reopened = SoftwareUpdateViewModel(service: service, currentVersion: current, defaults: defaults)
        XCTAssertTrue(reopened.includePrereleases)
    }

    func testRunningCopyOutsideApplicationsIsNotRevealed() {
        XCTAssertTrue(SoftwareUpdateViewModel.isInApplicationsFolder(URL(fileURLWithPath: "/Applications/VaultPass.app")))
        XCTAssertTrue(SoftwareUpdateViewModel.isInApplicationsFolder(
            URL(fileURLWithPath: SoftwareUpdateViewModel.userApplicationsFolder).appendingPathComponent("VaultPass.app")))
        XCTAssertFalse(SoftwareUpdateViewModel.userApplicationsFolder.contains("/Library/Containers/"))
        XCTAssertFalse(SoftwareUpdateViewModel.isInApplicationsFolder(URL(fileURLWithPath: "/Users/x/Downloads/VaultPass.app")))
        XCTAssertFalse(SoftwareUpdateViewModel.isInApplicationsFolder(URL(fileURLWithPath: "/Applications/Utilities/VaultPass.app")))
    }
}

#endif
