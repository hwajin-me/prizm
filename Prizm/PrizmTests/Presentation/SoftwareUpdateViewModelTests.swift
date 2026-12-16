import XCTest
@testable import Prizm

/// Scripted update service; never touches the network or the file system.
private final class MockUpdateService: SoftwareUpdateService, @unchecked Sendable {
    private let lock = NSLock()
    var canVerifyUpdates = true
    var installationSource: InstallationSource = .direct
    private var _checkResult: Result<UpdateCheckResult, Error> = .success(.upToDate)
    private var _prepareResult: Result<URL, Error> = .success(URL(fileURLWithPath: "/nonexistent/Unpacked/Prizm.app"))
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

    func check(current: SemanticVersion) async throws -> UpdateCheckResult {
        lock.withLock { checks += 1 }
        return try checkResult.get()
    }

    func prepare(_ update: AvailableUpdate, current: SemanticVersion) async throws -> URL {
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
                                         archiveURL: URL(string: "https://github.com/a/Prizm-1.1.0.zip")!,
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
        let destination = FileManager.default.temporaryDirectory.appendingPathComponent("Prizm-\(UUID().uuidString).app")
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
        let first = URL(fileURLWithPath: "/nonexistent/first/Unpacked/Prizm.app")
        let second = URL(fileURLWithPath: "/nonexistent/second/Unpacked/Prizm.app")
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
        let late = URL(fileURLWithPath: "/nonexistent/late/Unpacked/Prizm.app")
        service.script([(.milliseconds(40), .success(late))])
        let model = await readyModel(service)
        model.download()
        model.cancel()
        await waitUntil { service.discarded == [late] }
        XCTAssertEqual(model.state, .available(update))
    }

    func testNewCheckDiscardsUnsavedDownload() async {
        let service = MockUpdateService()
        let app = URL(fileURLWithPath: "/nonexistent/kept/Unpacked/Prizm.app")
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
        model.chooseDestination = { _ in URL(fileURLWithPath: "/nonexistent/Prizm.app") }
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
        let installed = URL(fileURLWithPath: "/Applications/Prizm.app")
        let model = SoftwareUpdateViewModel(service: service, currentVersion: current, defaults: AppDefaults.ephemeral(),
                                            runningApp: installed)
        let destination = FileManager.default.temporaryDirectory.appendingPathComponent("Prizm-\(UUID().uuidString).app")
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

    func testRunningCopyOutsideApplicationsIsNotRevealed() {
        XCTAssertTrue(SoftwareUpdateViewModel.isInApplicationsFolder(URL(fileURLWithPath: "/Applications/Prizm.app")))
        XCTAssertTrue(SoftwareUpdateViewModel.isInApplicationsFolder(
            URL(fileURLWithPath: SoftwareUpdateViewModel.userApplicationsFolder).appendingPathComponent("Prizm.app")))
        XCTAssertFalse(SoftwareUpdateViewModel.userApplicationsFolder.contains("/Library/Containers/"))
        XCTAssertFalse(SoftwareUpdateViewModel.isInApplicationsFolder(URL(fileURLWithPath: "/Users/x/Downloads/Prizm.app")))
        XCTAssertFalse(SoftwareUpdateViewModel.isInApplicationsFolder(URL(fileURLWithPath: "/Applications/Utilities/Prizm.app")))
    }
}
