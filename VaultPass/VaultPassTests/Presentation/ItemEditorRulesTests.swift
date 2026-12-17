import XCTest
@testable import VaultPass

/// Rules behind the item editor's layout and inline checks: sheet size, first focus, password
/// strength wording, setup key and website checks, custom field drag order and linked fields.
@MainActor
final class ItemEditorRulesTests: XCTestCase {

    // MARK: Sheet size

    func testSheetOpensAtTheRememberedSizeButNeverBelowTheMinimum() {
        XCTAssertEqual(EditorSheetSize.ideal(saved: 0, minimum: 560, fallback: 640), 640, "Nothing saved yet")
        XCTAssertEqual(EditorSheetSize.ideal(saved: 900, minimum: 560, fallback: 640), 900)
        XCTAssertEqual(EditorSheetSize.ideal(saved: 300, minimum: 560, fallback: 640), 560)
        XCTAssertEqual(EditorSheetSize.ideal(saved: .nan, minimum: 560, fallback: 640), 640)
        XCTAssertEqual(EditorSheetSize.ideal(saved: 50_000, minimum: 560, fallback: 640), 640, "Damaged value")
    }

    // MARK: First focus

    func testNewItemsStartAtTheNameAndFilledItemsDoNot() {
        XCTAssertEqual(EditorInitialFocus.target(isCreating: true, name: "Bank"), .name)
        XCTAssertEqual(EditorInitialFocus.target(isCreating: false, name: "  "), .name, "The one required field is empty")
        XCTAssertEqual(EditorInitialFocus.target(isCreating: false, name: "Bank"), .none)
    }

    // MARK: Password strength

    func testEmptyPasswordHasNoMeter() {
        XCTAssertNil(PasswordStrengthAssessment.of(""))
    }

    func testCommonAndShortPasswordsAreWeak() {
        let common = PasswordStrengthAssessment.of("password")
        XCTAssertEqual(common?.isWeak, true)
        XCTAssertEqual(common?.label, "Weak: a commonly used password")
        XCTAssertEqual(PasswordStrengthAssessment.of("kx7q")?.isWeak, true)
    }

    func testAStrongPasswordIsNeverCalledStrong() throws {
        let assessment = try XCTUnwrap(PasswordStrengthAssessment.of("v9#Lq2!xR7@mT4$zK8&pW3"))
        XCTAssertFalse(assessment.isWeak)
        XCTAssertEqual(assessment.label, "No common weaknesses found",
                       "The estimator only claims weakness; the UI must not promise strength")
        XCTAssertGreaterThan(assessment.fraction, 0.5)
        XCTAssertLessThanOrEqual(assessment.fraction, 1)
    }

    // MARK: Setup key

    func testSetupKeyIsCheckedAsItIsTyped() {
        XCTAssertNil(SetupKeyValidation.error(nil))
        XCTAssertNil(SetupKeyValidation.error(""))
        XCTAssertNil(SetupKeyValidation.error("JBSWY3DPEHPK3PXP"))
        XCTAssertNil(SetupKeyValidation.error("otpauth://totp/Example:alex?secret=JBSWY3DPEHPK3PXP&issuer=Example"))
        XCTAssertEqual(SetupKeyValidation.error("https://example.com"), SetupKeyValidation.message)
    }

    // MARK: Code preview schedule

    func testPreviewWakesJustAfterThePeriodEnds() {
        let start = Date(timeIntervalSince1970: 1_800_000_000) // A multiple of 30.
        let margin = OneTimeCodePreviewSchedule.boundaryMargin
        XCTAssertEqual(OneTimeCodePreviewSchedule.secondsUntilNextPeriod(period: 30, now: start), 30 + margin, accuracy: 0.001)
        XCTAssertEqual(OneTimeCodePreviewSchedule.secondsUntilNextPeriod(period: 30, now: start + 29.5), 0.5 + margin, accuracy: 0.001)
        XCTAssertEqual(OneTimeCodePreviewSchedule.secondsUntilNextPeriod(period: 60, now: start + 45), 15 + margin, accuracy: 0.001)
        XCTAssertEqual(OneTimeCodePreviewSchedule.secondsUntilNextPeriod(period: 0, now: start + 0.25), 0.75 + margin, accuracy: 0.001,
                       "A zero period is treated as one second, never a busy loop")
    }

    // MARK: Website prefill

    func testUntouchedPrefixCountsAsEmpty() {
        XCTAssertTrue(LoginURIPrefill.isUntouched("https://"))
        XCTAssertTrue(LoginURIPrefill.isUntouched(" HTTPS:// "))
        XCTAssertFalse(LoginURIPrefill.isUntouched("https://example.com"))
        XCTAssertFalse(LoginURIPrefill.isUntouched(""))
    }

    func testSavingBlanksUntouchedWebsiteRowsOnly() {
        var item = DraftVaultItem.blank(type: .login)
        guard case .login(var login) = item.content else { return XCTFail("Not a login") }
        login.uris = [DraftLoginURI(uri: "https://"), DraftLoginURI(uri: "https://example.com")]
        item.content = .login(login)

        guard case .login(let cleaned) = LoginURIPrefill.cleaned(item).content else { return XCTFail("Not a login") }
        XCTAssertEqual(cleaned.uris.map(\.uri), ["", "https://example.com"])
    }

    // MARK: Custom field drag order

    func testDraggingDownMovesTheFieldOnePlaceAtATime() {
        // Section order: fields at positions 2, 5, 7, 9. Drag 2 onto 7.
        let swaps = CustomFieldsEditSection.reorderSwaps(moving: 2, onto: 7, order: [2, 5, 7, 9])
        XCTAssertEqual(swaps, [.init(from: 2, to: 5), .init(from: 5, to: 7)])
        XCTAssertEqual(apply(swaps, to: [2, 5, 7, 9]), [5, 7, 2, 9])
    }

    func testDraggingUpMovesTheFieldOnePlaceAtATime() {
        let swaps = CustomFieldsEditSection.reorderSwaps(moving: 9, onto: 5, order: [2, 5, 7, 9])
        XCTAssertEqual(apply(swaps, to: [2, 5, 7, 9]), [2, 9, 5, 7])
    }

    func testDroppingOnItselfOrOutsideTheSectionChangesNothing() {
        XCTAssertTrue(CustomFieldsEditSection.reorderSwaps(moving: 5, onto: 5, order: [2, 5]).isEmpty)
        XCTAssertTrue(CustomFieldsEditSection.reorderSwaps(moving: 3, onto: 5, order: [2, 5]).isEmpty)
    }

    func testFieldAndSectionDragPayloadsDoNotMix() {
        XCTAssertEqual(CustomFieldsEditSection.draggedField(CustomFieldsEditSection.fieldDragPrefix + "4"), 4)
        XCTAssertNil(CustomFieldsEditSection.draggedField("vaultpass-custom-field-section:4"))
        XCTAssertNil(CustomFieldsEditSection.draggedSection(CustomFieldsEditSection.fieldDragPrefix + "4"))
    }

    // MARK: Organization ownership

    private struct NoCreate: CreateVaultItemUseCase {
        func execute(draft: DraftVaultItem) async throws -> VaultItem { throw CancellationError() }
    }

    func testPersonalOwnershipPolicyOpensNewItemsOnAnOrganization() {
        let organizations = [Organization(id: "org", name: "Team", role: .user)]
        let collections = [OrgCollection(id: "col", organizationId: "org", name: "Shared")]
        let policies = EffectivePolicies(personalOwnershipOrganizationIds: ["org"])
        let model = ItemEditViewModel(type: .login, useCase: NoCreate(), organizations: organizations,
                                      collections: collections, policies: policies)
        XCTAssertEqual(model.draft.organizationId, "org")
        XCTAssertEqual(model.draft.collectionIds, ["col"])
        XCTAssertFalse(model.hasChanges, "The default owner is the starting point, not an edit")
        XCTAssertNil(model.ownershipRefusal)
        XCTAssertFalse(model.allowsPersonalOwnership)

        model.setOwner(nil)
        XCTAssertEqual(model.ownershipRefusal, PolicyEvaluator.personalOwnershipMessage)
        model.draft.name = "Bank"
        XCTAssertFalse(model.canSave, "A personal item cannot be saved under the policy")
        model.save()
        XCTAssertEqual(model.saveError, PolicyEvaluator.personalOwnershipMessage)
    }

    func testWithoutAPolicyNewItemsStayPersonal() {
        let model = ItemEditViewModel(type: .login, useCase: NoCreate(),
                                      organizations: [Organization(id: "org", name: "Team", role: .user)],
                                      policies: .none)
        XCTAssertNil(model.draft.organizationId)
        XCTAssertTrue(model.allowsPersonalOwnership)
        XCTAssertNil(model.ownershipRefusal)
    }

    // MARK: Linked fields

    func testLinkTargetsFollowTheItemType() {
        XCTAssertEqual(LinkedFieldChoices.targets(for: .login), [.loginUsername, .loginPassword])
        XCTAssertTrue(LinkedFieldChoices.targets(for: .card).contains(.cardNumber))
        XCTAssertTrue(LinkedFieldChoices.targets(for: .identity).contains(.identityEmail))
        XCTAssertTrue(LinkedFieldChoices.targets(for: .secureNote).isEmpty)
        XCTAssertTrue(LinkedFieldChoices.targets(for: .sshKey).isEmpty)
    }

    func testLinkedFieldNamesSayWhatTheyMirror() {
        XCTAssertEqual(LinkedFieldChoices.name(for: .loginPassword, existing: []), "Password")
        XCTAssertEqual(LinkedFieldChoices.name(for: .loginPassword, existing: ["Password"]), "Password 2")
    }

    /// Plays swaps on a list of entry ids standing at those positions.
    private func apply(_ swaps: [CustomFieldsEditSection.FieldSwap], to order: [Int]) -> [Int] {
        var entries = Dictionary(uniqueKeysWithValues: order.map { ($0, $0) })
        for swap in swaps { entries.swapAt(swap.from, swap.to) }
        return order.map { entries[$0]! }
    }
}

private extension Dictionary where Key == Int, Value == Int {
    mutating func swapAt(_ a: Int, _ b: Int) {
        let first = self[a]
        self[a] = self[b]
        self[b] = first
    }
}
