import XCTest
@testable import VaultPass

@MainActor
final class IntegrationWiringTests: XCTestCase {
    private struct Create: CreateVaultItemUseCase {
        func execute(draft: DraftVaultItem) async throws -> VaultItem { throw CancellationError() }
    }
    private struct Edit: EditVaultItemUseCase {
        func execute(draft: DraftVaultItem) async throws -> VaultItem { throw CancellationError() }
    }
    /// Creation also receives the edit use case (icon metadata is stored after the first save).
    func testCreateModeWithEditUseCaseIsNotTreatedAsEditing() {
        let model = ItemEditViewModel(type: .login, useCase: Create(), editUseCase: Edit())
        XCTAssertFalse(model.isEditing)
    }
    func testEveryTemplateIsAcceptedAsUnmodifiedCreateDraft() {
        for template in ItemTemplate.allCreatable {
            let draft = DraftVaultItem.blank(template: template)
            let model = ItemEditViewModel(type: .secureNote, template: template, useCase: Create())
            XCTAssertEqual(model.draft.content, draft.content)
            XCTAssertEqual(model.draft.name, draft.name)
            XCTAssertFalse(model.isEditing)
            XCTAssertFalse(model.hasChanges)
        }
    }
    func testRevealTimeoutMirrorsIncludingNever() throws {
        let defaults = InMemoryDefaults()
        let repository = SettingsSyncRepositoryImpl(store: SettingsSyncRepositoryTests.Store(), defaults: defaults)
        for value in [30.0, 0.0, 60.0] {
            var settings = repository.settings
            settings.revealTimeout = value
            try repository.update(settings)
            XCTAssertEqual(defaults.double(forKey: "secretRevealTimeoutSeconds"), value)
        }
        XCTAssertFalse(AppVisibilityPolicy.shouldLock(timeout: 0, idle: 10000, unlockedFor: 10000))
        XCTAssertTrue(AppVisibilityPolicy.shouldLock(timeout: 60, idle: 61, unlockedFor: 61))
    }
}
