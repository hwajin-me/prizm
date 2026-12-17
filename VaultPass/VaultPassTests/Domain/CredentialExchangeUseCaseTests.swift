import AuthenticationServices
import XCTest
@testable import VaultPass

@MainActor
final class CredentialExchangeUseCaseTests: XCTestCase {
    private func login(_ id: String, _ url: String, _ username: String = "alice") -> VaultItem {
        VaultItem(id: id, name: id, isFavorite: false, isDeleted: false,
                  creationDate: .distantPast, revisionDate: .distantPast,
                  content: .login(LoginContent(username: username, password: "fixture", uris: [.init(uri: url, matchType: nil)],
                                               totp: nil, notes: nil, customFields: [])))
    }

    func testPreviewDetectsExistingAndInBatchDuplicatesWithoutWriting() async throws {
        let vault = MockVaultRepository()
        vault.populate(items: [login("existing", "https://example.com")], folders: [],
                       organizations: [], collections: [], syncedAt: Date())
        let service = ExchangeServiceFixture()
        service.batch.drafts = [login("one", "https://WWW.EXAMPLE.com/a"),
                                login("two", "other.example"), login("three", "https://other.example/b"),
                                login("four", "example.com", "Alice")].map(DraftVaultItem.init)
        let preview = try await ImportCredentialsUseCaseImpl(service: service, vault: vault).execute(token: UUID())
        XCTAssertEqual(preview.entries.map(\.isDuplicate), [true, false, true, false])
        XCTAssertEqual(vault.createCallCount, 0)
    }

    func testOfflineImportAndExportNeverContactSystem() async {
        let vault = MockVaultRepository()
        vault.offlineReadOnly = true
        let service = ExchangeServiceFixture()
        do {
            _ = try await ImportCredentialsUseCaseImpl(service: service, vault: vault).execute(token: UUID())
            XCTFail("Expected read-only failure")
        } catch { XCTAssertTrue(error is VaultAccessError) }
        do {
            _ = try await ExportCredentialsUseCaseImpl(service: service, vault: vault).execute(itemIDs: ["one"])
            XCTFail("Expected read-only failure")
        } catch { XCTAssertTrue(error is VaultAccessError) }
        XCTAssertEqual(service.receiveCount, 0)
        XCTAssertTrue(service.sent.isEmpty)
    }

    func testLockDuringSystemImportDiscardsReceivedSecrets() async {
        let vault = MockVaultRepository()
        let service = ExchangeServiceFixture()
        service.onReceive = { await vault.clearVault() }
        do {
            _ = try await ImportCredentialsUseCaseImpl(service: service, vault: vault).execute(token: UUID())
            XCTFail("Expected locked failure")
        } catch { XCTAssertTrue(error is VaultError) }
    }

    func testExportUsesOnlySelectedDetails() async throws {
        let vault = MockVaultRepository()
        vault.populate(items: [login("one", "example.com"), login("two", "other.example")], folders: [],
                       organizations: [], collections: [], syncedAt: Date())
        let service = ExchangeServiceFixture()
        _ = try await ExportCredentialsUseCaseImpl(service: service, vault: vault).execute(itemIDs: ["two"])
        XCTAssertEqual(service.sent.map(\.id), ["two"])
        guard case .login(let login) = service.sent.first?.content else { return XCTFail("Expected login") }
        XCTAssertEqual(login.password, "fixture")
    }

    func testExportAdapterRejectsStaleSessionBeforeSystemApproval() async {
        let vault = MockVaultRepository()
        let generation = vault.sessionGeneration
        let item = login("one", "example.com")
        await vault.clearVault()
        do {
            _ = try await CredentialExchangeServiceImpl(vault: vault).send(
                items: [item], expectedGeneration: generation
            )
            XCTFail("Expected stale session failure")
        } catch { XCTAssertTrue(error is VaultError) }
    }

    func testExportMaps5000ItemsWithOneBulkLookup() async throws {
        let vault = MockVaultRepository()
        let items = (0..<5000).map { login(String($0), "https://example.com") }
        vault.populate(items: items, folders: [], organizations: [], collections: [], syncedAt: Date())
        let service = ExchangeServiceFixture()
        _ = try await ExportCredentialsUseCaseImpl(service: service, vault: vault)
            .execute(itemIDs: Set(items.map(\.id)))
        XCTAssertEqual(vault.allItemsCallCount, 1)
        XCTAssertEqual(vault.itemDetailCallCount, 0)
        XCTAssertEqual(try CredentialExchangeMapper.exportItems(service.sent).account.items.count, 5000)
    }

    func testEmptyExportDoesNotContactSystem() async {
        let service = ExchangeServiceFixture()
        do {
            _ = try await ExportCredentialsUseCaseImpl(service: service, vault: MockVaultRepository()).execute(itemIDs: [])
            XCTFail("Expected empty selection failure")
        } catch { XCTAssertTrue(error is CredentialExchangeError) }
        XCTAssertTrue(service.sent.isEmpty)
    }

    func testRepromptItemsLeaveOnlyAfterTheMasterPasswordWasVerified() async throws {
        let vault = MockVaultRepository()
        let base = login("guarded", "example.com")
        let guarded = VaultItem(id: base.id, name: base.name, isFavorite: false, isDeleted: false,
                                creationDate: base.creationDate, revisionDate: base.revisionDate, content: base.content,
                                reprompt: 1)
        vault.populate(items: [guarded], folders: [], organizations: [], collections: [], syncedAt: Date())
        let service = ExchangeServiceFixture()
        let useCase = ExportCredentialsUseCaseImpl(service: service, vault: vault)
        do {
            _ = try await useCase.execute(itemIDs: ["guarded"])
            XCTFail("Expected the master password to be required")
        } catch {
            guard case .reauthenticationRequired? = error as? CredentialExchangeError else {
                return XCTFail("Unexpected error: \(error)")
            }
        }
        XCTAssertTrue(service.sent.isEmpty, "Nothing reaches the system before the check")
        _ = try await useCase.execute(itemIDs: ["guarded"], repromptVerified: true)
        XCTAssertEqual(service.sent.map(\.id), ["guarded"])
    }
}

@MainActor
private final class ExchangeServiceFixture: CredentialExchangeService {
    var batch = CredentialImportBatch(drafts: [], pending: [])
    var sent: [VaultItem] = []
    var receiveCount = 0
    var onReceive: (() async -> Void)?
    func receive(token: UUID) async throws -> CredentialImportBatch {
        receiveCount += 1
        await onReceive?()
        return batch
    }
    func send(items: [VaultItem], expectedGeneration: UInt64) async throws -> CredentialExportSummary {
        sent = items
        return .init(exportedItems: items.count, skippedAttachments: 2, skippedItems: 0, skippedPasskeys: 0)
    }
}
