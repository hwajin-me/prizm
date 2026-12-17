import XCTest
@testable import VaultPass

/// Which organization policies apply to the user, and each local rule they drive.
@MainActor
final class PolicyEvaluatorTests: XCTestCase {
    private let owned = Organization(id: "owned", name: "Owned", role: .owner)
    private let admin = Organization(id: "admin", name: "Admin", role: .admin)
    private let member = Organization(id: "member", name: "Member", role: .user)
    private let custom = Organization(id: "custom", name: "Custom", role: .custom)

    private func effective(_ policies: [OrganizationPolicy]) -> EffectivePolicies {
        PolicyEvaluator.effective(policies: policies, organizations: [owned, admin, member, custom])
    }

    // MARK: Exemptions

    func testOwnersAndAdminsAreExemptFromMostPolicies() {
        for org in ["owned", "admin"] {
            let result = effective([OrganizationPolicy(organizationId: org, type: .personalOwnership),
                                    OrganizationPolicy(organizationId: org, type: .disableSend),
                                    OrganizationPolicy(organizationId: org, type: .disablePersonalVaultExport)])
            XCTAssertEqual(result, .none, org)
        }
        let member = effective([OrganizationPolicy(organizationId: "member", type: .disableSend)])
        XCTAssertTrue(member.sendDisabled)
        let custom = effective([OrganizationPolicy(organizationId: "custom", type: .disableSend)])
        XCTAssertTrue(custom.sendDisabled, "Custom roles are not exempt: their permissions are unknown")
    }

    func testGeneratorPolicyAppliesToEveryoneAndTimeoutSparesOnlyOwners() {
        let generator = PasswordGeneratorPolicy(minLength: 20)
        XCTAssertEqual(effective([OrganizationPolicy(organizationId: "owned", type: .passwordGenerator,
                                                     passwordGenerator: generator)]).passwordGenerator, generator)
        XCTAssertNil(effective([OrganizationPolicy(organizationId: "owned", type: .maximumVaultTimeout,
                                                   maximumVaultTimeoutMinutes: 5)]).maximumVaultTimeoutMinutes)
        XCTAssertEqual(effective([OrganizationPolicy(organizationId: "admin", type: .maximumVaultTimeout,
                                                     maximumVaultTimeoutMinutes: 5)]).maximumVaultTimeoutMinutes, 5)
    }

    func testPoliciesOfUnknownOrganizationsAreIgnored() {
        XCTAssertEqual(effective([OrganizationPolicy(organizationId: "elsewhere", type: .disableSend)]), .none)
    }

    func testStrictestValuesWinAcrossOrganizations() {
        let result = PolicyEvaluator.effective(policies: [
            OrganizationPolicy(organizationId: "member", type: .maximumVaultTimeout, maximumVaultTimeoutMinutes: 30),
            OrganizationPolicy(organizationId: "custom", type: .maximumVaultTimeout, maximumVaultTimeoutMinutes: 10),
            OrganizationPolicy(organizationId: "member", type: .passwordGenerator,
                               passwordGenerator: PasswordGeneratorPolicy(defaultKind: .password, minLength: 14, useUppercase: true)),
            OrganizationPolicy(organizationId: "custom", type: .passwordGenerator,
                               passwordGenerator: PasswordGeneratorPolicy(defaultKind: .passphrase, minLength: 12, minNumbers: 3)),
            OrganizationPolicy(organizationId: "custom", type: .sendOptions, disableHideEmail: true),
        ], organizations: [member, custom])
        XCTAssertEqual(result.maximumVaultTimeoutMinutes, 10)
        XCTAssertEqual(result.passwordGenerator?.minLength, 14)
        XCTAssertEqual(result.passwordGenerator?.minNumbers, 3)
        XCTAssertEqual(result.passwordGenerator?.useUppercase, true)
        XCTAssertEqual(result.passwordGenerator?.defaultKind, .passphrase)
        XCTAssertTrue(result.hideEmailDisabled)
    }

    // MARK: Attribution

    func testRestrictionsNameTheOrganizationsThatRequireThem() {
        let acme = Organization(id: "acme", name: "Acme", role: .user)
        let family = Organization(id: "family", name: "Smith Family", role: .user)
        let result = PolicyEvaluator.effective(policies: [
            OrganizationPolicy(organizationId: "family", type: .disableSend),
            OrganizationPolicy(organizationId: "acme", type: .disableSend),
            OrganizationPolicy(organizationId: "acme", type: .sendOptions, disableHideEmail: false),
        ], organizations: [family, acme])
        XCTAssertEqual(result.attribution(.disableSend), "Required by Acme and Smith Family.")
        XCTAssertEqual(PolicyEvaluator.sendRefusal(policies: result),
                       PolicyEvaluator.sendDisabledMessage + " Required by Acme and Smith Family.")
        XCTAssertNil(result.attribution(.sendOptions), "A policy that asks for nothing names no one")
        XCTAssertEqual(EffectivePolicies(sendDisabled: true).attributed("Blocked.", .disableSend), "Blocked.",
                       "Without known names the message stands alone")
        XCTAssertNil(PolicyEvaluator.sendRefusal(policies: .none))
    }

    // MARK: Personal ownership

    func testNewPersonalItemsAreRefusedUnderPersonalOwnership() {
        let policies = effective([OrganizationPolicy(organizationId: "member", type: .personalOwnership)])
        XCTAssertEqual(policies.personalOwnershipOrganizationIds, ["member"])
        XCTAssertEqual(PolicyEvaluator.creationRefusal(organizationId: nil, policies: policies),
                       PolicyEvaluator.personalOwnershipMessage + " Required by Member.")
        XCTAssertNil(PolicyEvaluator.creationRefusal(organizationId: "member", policies: policies))
        XCTAssertNil(PolicyEvaluator.creationRefusal(organizationId: nil, policies: .none))
    }

    func testDefaultOwnerPrefersThePolicyOrganizationAndAWritableCollection() {
        let policies = EffectivePolicies(personalOwnershipOrganizationIds: ["member"])
        var readOnly = OrgCollection(id: "a", organizationId: "member", name: "A")
        readOnly.readOnly = true
        let collections = [readOnly, OrgCollection(id: "b", organizationId: "member", name: "B"),
                           OrgCollection(id: "c", organizationId: "admin", name: "C")]
        XCTAssertEqual(PolicyEvaluator.defaultOwner(organizations: [admin, member], collections: collections, policies: policies),
                       OwnerChoice(organizationId: "member", collectionIds: ["b"]))
        XCTAssertEqual(PolicyEvaluator.defaultOwner(organizations: [member, admin], collections: collections, policies: .none)?
                        .organizationId, "admin", "Without a preference, alphabetical")
        XCTAssertNil(PolicyEvaluator.defaultOwner(organizations: [], collections: [], policies: policies))
    }

    // MARK: Export

    func testPersonalExportIsRefusedOnlyWhenPersonalItemsAreIncluded() {
        let policies = EffectivePolicies(personalVaultExportDisabled: true)
        XCTAssertEqual(PolicyEvaluator.exportRefusal(organizationIds: ["org", nil], policies: policies),
                       PolicyEvaluator.personalExportMessage)
        XCTAssertNil(PolicyEvaluator.exportRefusal(organizationIds: ["org"], policies: policies))
        XCTAssertNil(PolicyEvaluator.exportRefusal(organizationIds: [nil], policies: .none))
    }

    // MARK: Auto-lock

    func testLockChoicesAreCappedAndNeverIsRemoved() {
        let options: [Double] = [60, 300, 600, 1800, 3600, 86_400, 0]
        XCTAssertEqual(PolicyEvaluator.lockTimeoutOptions(options, maximumMinutes: 15), [60, 300, 600, 900])
        XCTAssertEqual(PolicyEvaluator.lockTimeoutOptions(options, maximumMinutes: 30), [60, 300, 600, 1800])
        XCTAssertEqual(PolicyEvaluator.lockTimeoutOptions(options, maximumMinutes: nil), options)
    }

    func testStoredLongerChoiceWorksAsTheMaximum() {
        XCTAssertEqual(PolicyEvaluator.cappedLockTimeout(0, maximumMinutes: 15), 900, "Never becomes the maximum")
        XCTAssertEqual(PolicyEvaluator.cappedLockTimeout(3600, maximumMinutes: 15), 900)
        XCTAssertEqual(PolicyEvaluator.cappedLockTimeout(300, maximumMinutes: 15), 300)
        XCTAssertEqual(PolicyEvaluator.cappedLockTimeout(0, maximumMinutes: nil), 0)
    }

    // MARK: Generator

    func testGeneratorSettingsAreRaisedNeverLowered() {
        var config = PasswordGeneratorConfig()
        config.length = 10
        config.includeSymbols = false
        config.wordCount = 4
        let policy = PasswordGeneratorPolicy(minLength: 16, useSpecial: true, minNumbers: 3, minNumberWords: 6,
                                             capitalize: true)
        let applied = PolicyEvaluator.applying(policy, to: config)
        XCTAssertEqual(applied.length, 16)
        XCTAssertTrue(applied.includeSymbols)
        XCTAssertTrue(applied.includeDigits)
        XCTAssertEqual(applied.minimumDigits, 3)
        XCTAssertEqual(applied.wordCount, 6)
        XCTAssertTrue(applied.capitalize)

        config.length = 40
        XCTAssertEqual(PolicyEvaluator.applying(policy, to: config).length, 40, "A longer choice is kept")
        XCTAssertEqual(PolicyEvaluator.applying(nil, to: config), config)
        XCTAssertEqual(PolicyEvaluator.applying(PasswordGeneratorPolicy(minNumberWords: 20), to: config).wordCount, 20,
                       "A minimum is never lowered")
    }

    func testMinimumsBeyondTheGeneratorAreRefusedNotLowered() {
        XCTAssertNil(PolicyEvaluator.generatorProblem(PasswordGeneratorPolicy(
            minLength: 128, useUppercase: true, useLowercase: true, minNumbers: 9, minSpecial: 9, minNumberWords: 20)),
            "Bitwarden's largest values fit")
        XCTAssertNotNil(PolicyEvaluator.generatorProblem(PasswordGeneratorPolicy(minNumberWords: 21)))
        XCTAssertNotNil(PolicyEvaluator.generatorProblem(PasswordGeneratorPolicy(minLength: 129)))
        XCTAssertNotNil(PolicyEvaluator.generatorProblem(PasswordGeneratorPolicy(minNumbers: 70, minSpecial: 70)))

        var tooMany = PasswordGeneratorConfig()
        tooMany.wordCount = 21
        XCTAssertThrowsError(try PasswordGenerator().generatePassphrase(config: tooMany, provider: MockRandomnessProvider())) {
            XCTAssertEqual($0 as? PasswordGeneratorError, .requirementsExceedLimit)
        }
        var tooManyCharacters = PasswordGeneratorConfig()
        tooManyCharacters.minimumDigits = 70
        tooManyCharacters.minimumSymbols = 70
        XCTAssertThrowsError(try PasswordGenerator().generatePassword(config: tooManyCharacters, provider: MockRandomnessProvider()))
    }

    func testTwelveWordPolicyGeneratesTwelveWordsAndTheControlShowsTwelve() {
        let policy = PasswordGeneratorPolicy(defaultKind: .passphrase, minNumberWords: 12)
        let model = PasswordGeneratorViewModel(provider: MockRandomnessProvider(), defaults: InMemoryDefaults(),
                                               policy: { policy }, policyAttribution: { nil })
        XCTAssertEqual(model.mode, .passphrase)
        XCTAssertEqual(model.wordCount, 12)
        XCTAssertEqual(model.minimumWordCount, 12)
        XCTAssertNil(model.errorMessage)
        XCTAssertEqual(model.generatedValue.components(separatedBy: model.separator).count, 12)
    }

    func testExtremePolicyIsSatisfiedExactly() {
        let policy = PasswordGeneratorPolicy(defaultKind: .password, minLength: 128, useUppercase: true,
                                             useLowercase: true, minNumbers: 9, minSpecial: 9)
        let model = PasswordGeneratorViewModel(provider: MockRandomnessProvider(), defaults: InMemoryDefaults(),
                                               policy: { policy }, policyAttribution: { nil })
        XCTAssertNil(model.errorMessage)
        XCTAssertEqual(model.length, 128)
        let password = model.generatedValue
        XCTAssertEqual(password.count, 128)
        XCTAssertGreaterThanOrEqual(password.filter(\.isNumber).count, 9)
        XCTAssertGreaterThanOrEqual(password.filter { "!@#$%^&*()_+-=[]{}|;':\",.<>?/".contains($0) }.count, 9)
        XCTAssertTrue(password.contains(where: \.isUppercase))
        XCTAssertTrue(password.contains(where: \.isLowercase))
    }

    func testAnImpossiblePolicyGeneratesNothingAndSaysWhy() {
        let model = PasswordGeneratorViewModel(provider: MockRandomnessProvider(), defaults: InMemoryDefaults(),
                                               policy: { PasswordGeneratorPolicy(minNumberWords: 30) },
                                               policyAttribution: { "Required by Acme." })
        XCTAssertEqual(model.generatedValue, "")
        XCTAssertEqual(model.errorMessage?.hasSuffix("Required by Acme."), true)
    }

    func testGeneratedPasswordHasTheRequiredDigitsAndSymbols() throws {
        var config = PasswordGeneratorConfig()
        config.length = 8
        config.minimumDigits = 4
        config.minimumSymbols = 3
        let password = try PasswordGenerator().generatePassword(config: config, provider: MockRandomnessProvider())
        XCTAssertGreaterThanOrEqual(password.filter(\.isNumber).count, 4)
        XCTAssertGreaterThanOrEqual(password.filter { "!@#$%^&*()_+-=[]{}|;':\",.<>?/".contains($0) }.count, 3)
        XCTAssertEqual(password.count, 9, "Grown to fit every guaranteed character: 4 + 3 + one upper + one lower")
    }
}
