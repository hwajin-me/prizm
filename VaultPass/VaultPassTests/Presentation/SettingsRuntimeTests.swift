import XCTest
@testable import VaultPass

@MainActor
final class SettingsRuntimeTests: XCTestCase {
    func testPendingRequiresEnabledNonemptyDifferentRemote() async throws {
        let store = SettingsSyncRepositoryTests.Store()
        let repository = SettingsSyncRepositoryImpl(store: store, defaults: InMemoryDefaults())
        let vm = SettingsSyncViewModel(repository: repository, defaults: InMemoryDefaults())
        vm.mirrorActiveServer(AppSettings(serverURL: "https://active.example", accountEmail: "a@example.com"))
        XCTAssertNil(vm.pendingServer)
        func remote(_ url: String, _ offset: Double) throws {
            store.values[SettingsSyncRepositoryImpl.cloudKey] = try JSONEncoder().encode(SettingsSyncEnvelope(settings: AppSettings(serverURL: url), modifiedAt: Date.distantFuture.addingTimeInterval(offset), writer: "remote"))
            store.onExternalChange?()
        }
        try remote("https://other.example", 0)
        XCTAssertNil(vm.pendingServer)
        repository.setEnabled(true)
        try remote("", 1)
        XCTAssertNil(vm.pendingServer)
        try remote("https://active.example", 2)
        XCTAssertNil(vm.pendingServer)
        try remote("https://other.example", 3)
        XCTAssertEqual(vm.pendingServer?.serverURL, "https://other.example")
        vm.mirrorActiveServer(AppSettings())
        XCTAssertEqual(vm.pendingServer?.serverURL, "https://other.example")
        var applied: AppSettings?
        vm.canApplyServer = { true }
        vm.writeActiveServer = { applied = $0 }
        await vm.applyRemoteServer()
        XCTAssertEqual(applied?.serverURL, "https://other.example")
        XCTAssertNil(vm.pendingServer)
        vm.setEnabled(false)
        XCTAssertNil(vm.pendingServer)
    }

    func testApplyWritesRealAuthEnvironment() async throws {
        let auth = AuthRepositoryImpl(apiClient: MockVaultPassAPIClient(),
            crypto: MockVaultPassCryptoService(), keychain: MockKeychainService(),
            biometricKeychain: MockBiometricKeychainService())
        let store = SettingsSyncRepositoryTests.Store()
        let repository = SettingsSyncRepositoryImpl(store: store,
            defaults: InMemoryDefaults())
        let vm = SettingsSyncViewModel(repository: repository, defaults: InMemoryDefaults())
        vm.canApplyServer = { true }
        vm.writeActiveServer = { try await AppContainer.applyServer($0, to: auth) }
        vm.setEnabled(true)
        store.values[SettingsSyncRepositoryImpl.cloudKey] = try JSONEncoder().encode(
            SettingsSyncEnvelope(settings: AppSettings(serverURL: "https://applied.example",
                apiURL: "https://api.applied.example"), modifiedAt: .distantFuture, writer: "remote"))
        store.onExternalChange?()
        XCTAssertNotNil(vm.pendingServer)
        await vm.applyRemoteServer()
        XCTAssertNil(vm.pendingServer)
        XCTAssertEqual(repository.settings.serverURL, "https://applied.example")
        XCTAssertEqual(auth.serverEnvironment?.base.absoluteString, "https://applied.example")
        XCTAssertEqual(auth.serverEnvironment?.overrides?.api?.absoluteString, "https://api.applied.example")
    }

    func testDurationLabels() {
        XCTAssertEqual(SettingsDurationFormatter.string(seconds: 0), "Never")
        XCTAssertEqual(SettingsDurationFormatter.string(seconds: 30), "30 seconds")
        XCTAssertEqual(SettingsDurationFormatter.string(seconds: 60), "1 minute")
        XCTAssertEqual(SettingsDurationFormatter.string(seconds: 300), "5 minutes")
        XCTAssertEqual(SettingsDurationFormatter.string(seconds: 3600), "1 hour")
    }
}
