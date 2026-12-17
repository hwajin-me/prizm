import XCTest
@testable import VaultPass

/// Shared-vault permissions per operation and per collection, as Bitwarden's clients decide
/// them (`Organization.canEditAnyCollection`, `CollectionView.canEdit` / `canDelete`), and the
/// hidden-password rule for AutoFill.
@MainActor
final class CollectionManagePermissionTests: XCTestCase {

    private func collection(_ id: String = "c", org: String = "org", manage: Bool = false,
                            readOnly: Bool = false, hidePasswords: Bool = false) -> OrgCollection {
        OrgCollection(id: id, organizationId: org, name: "Team", readOnly: readOnly,
                      hidePasswords: hidePasswords, manage: manage)
    }

    private func org(_ role: OrgRole, _ policy: OrgCollectionPolicy = .restrictive) -> Organization {
        Organization(id: "org", name: "Work", role: role, collectionPolicy: policy)
    }

    private func login(org: String? = "org", collections: [String] = ["c"],
                       access: ItemAccess = .unrestricted) -> VaultItem {
        VaultItem(id: "i", name: "Item", isFavorite: false, isDeleted: false, creationDate: .now, revisionDate: .now,
                  content: .login(LoginContent(username: "u", password: "p",
                                               uris: [LoginURI(uri: "https://example.com", matchType: nil)],
                                               totp: nil, notes: nil, customFields: [])),
                  organizationId: org, collectionIds: collections, access: access)
    }

    // MARK: - Collection management

    func testOwnersAndAdminsManageEveryCollection() {
        for role in [OrgRole.owner, .admin] {
            let organization = org(role)
            XCTAssertTrue(organization.canEdit(collection()), "\(role)")
            XCTAssertTrue(organization.canDelete(collection()), "\(role)")
            XCTAssertTrue(organization.canCreateCollections, "\(role)")
        }
    }

    func testManagerRoleIsNotAnOrganizationWideGrant() {
        let manager = org(.manager)
        XCTAssertFalse(manager.canEdit(collection(manage: false)))
        XCTAssertFalse(manager.canDelete(collection(manage: false)))
        XCTAssertTrue(manager.canEdit(collection(manage: true)))
    }

    func testRegularMemberWithManageMayRenameThatCollectionOnly() {
        let user = org(.user)
        XCTAssertTrue(user.canEdit(collection("a", manage: true)))
        XCTAssertFalse(user.canEdit(collection("b", manage: false)))
    }

    func testDeletingAManagedCollectionFollowsTheDeletionLimit() {
        var open = OrgCollectionPolicy.restrictive
        open.limitCollectionDeletion = false
        XCTAssertTrue(org(.user, open).canDelete(collection(manage: true)))
        XCTAssertFalse(org(.user).canDelete(collection(manage: true)), "limited (and missing) means admins only")
        XCTAssertTrue(org(.admin).canDelete(collection(manage: true)))
    }

    func testCustomGrantsCoverTheWholeOrganization() {
        let custom = org(.custom, OrgCollectionPolicy(createNewCollections: true, editAnyCollection: true,
                                                      deleteAnyCollection: true))
        XCTAssertTrue(custom.canEdit(collection(manage: false)))
        XCTAssertTrue(custom.canDelete(collection(manage: false)))
        XCTAssertTrue(custom.canCreateCollections)
        XCTAssertFalse(org(.custom).canEdit(collection(manage: false)), "no grant, no manage: read only")
    }

    func testCreatingCollectionsFollowsTheCreationLimit() {
        XCTAssertFalse(org(.user).canCreateCollections)
        XCTAssertFalse(org(.manager).canCreateCollections)
        var open = OrgCollectionPolicy.restrictive
        open.limitCollectionCreation = false
        XCTAssertTrue(org(.user, open).canCreateCollections)
    }

    func testACollectionOfAnotherOrganizationIsNeverManagedHere() {
        XCTAssertFalse(org(.owner).canEdit(collection(org: "other", manage: true)))
        XCTAssertFalse(org(.owner).canDelete(collection(org: "other", manage: true)))
    }

    // MARK: - Sync decoding

    func testCollectionManageFlagIsDecodedInBothCasings() throws {
        let camel = try JSONDecoder().decode(RawCollection.self, from: Data(
            #"{"id":"c","organizationId":"o","name":"n","manage":true,"readOnly":true,"hidePasswords":true}"#.utf8))
        XCTAssertTrue(camel.manage)
        let mapped = OrgCollection(camel, name: "Team")
        XCTAssertTrue(mapped.manage && mapped.readOnly && mapped.hidePasswords)
        let pascal = try JSONDecoder().decode(RawCollection.self, from: Data(
            #"{"Id":"c","OrganizationId":"o","Name":"n","Manage":true}"#.utf8))
        XCTAssertTrue(pascal.manage)
        let old = try JSONDecoder().decode(RawCollection.self, from: Data(#"{"id":"c","organizationId":"o","name":"n"}"#.utf8))
        XCTAssertFalse(old.manage, "older servers: deny by default")
    }

    func testOrganizationPolicyIsDecodedAndMissingFlagsAreRestrictive() throws {
        let full = try JSONDecoder().decode(RawOrganization.self, from: Data(#"""
            {"id":"o","name":"n","key":"k","type":4,"limitCollectionCreation":false,"limitCollectionDeletion":false,
             "permissions":{"createNewCollections":true,"editAnyCollection":true,"deleteAnyCollection":false,"manageUsers":true}}
            """#.utf8))
        XCTAssertEqual(OrgCollectionPolicy(full),
                       OrgCollectionPolicy(createNewCollections: true, editAnyCollection: true, deleteAnyCollection: false,
                                           limitCollectionCreation: false, limitCollectionDeletion: false))
        let bare = try JSONDecoder().decode(RawOrganization.self, from: Data(#"{"Id":"o","Name":"n","Key":"k","Type":3}"#.utf8))
        XCTAssertEqual(OrgCollectionPolicy(bare), .restrictive)
        let combined = try JSONDecoder().decode(RawOrganization.self, from: Data(
            #"{"id":"o","name":"n","key":"k","type":2,"limitCollectionCreationDeletion":false}"#.utf8))
        XCTAssertFalse(OrgCollectionPolicy(combined).limitCollectionCreation, "older combined setting")
        XCTAssertFalse(OrgCollectionPolicy(combined).limitCollectionDeletion)
        let malformed = try JSONDecoder().decode(RawOrganization.self, from: Data(
            #"{"id":"o","name":"n","key":"k","type":2,"permissions":"yes"}"#.utf8))
        XCTAssertNil(malformed.permissions, "an unreadable grant must not drop the organization")
    }

    func testOrganizationPolicySurvivesTheOfflineCacheRoundTrip() throws {
        let raw = RawOrganization(id: "o", name: "n", key: "k", type: 4,
                                  permissions: RawOrgPermissions(editAnyCollection: true),
                                  limitCollectionCreation: false, limitCollectionDeletion: true)
        let decoded = try JSONDecoder().decode(RawOrganization.self, from: JSONEncoder().encode(raw))
        XCTAssertEqual(decoded, raw)
    }

    // MARK: - Repository boundary

    func testRepositoryChecksEachCollectionNotTheRole() async throws {
        let api = MockVaultPassAPIClient()
        let repository = VaultRepositoryImpl(apiClient: api, crypto: MockVaultPassCryptoService())
        await repository.populate(items: [], folders: [], organizations: [org(.manager)],
                                  collections: [collection("managed", manage: true), collection("assigned")],
                                  syncedAt: Date())
        do {
            _ = try await repository.renameCollection(id: "assigned", organizationId: "org", name: "Name")
            XCTFail("A manager renamed a collection without Manage access")
        } catch { XCTAssertEqual(error as? SharingError, .collectionPermissionDenied) }
        do {
            try await repository.deleteCollection(id: "managed", organizationId: "org")
            XCTFail("Deletion is limited to admins when the server does not say otherwise")
        } catch { XCTAssertEqual(error as? SharingError, .collectionPermissionDenied) }
        do {
            _ = try await repository.createCollection(name: "Name", organizationId: "org")
            XCTFail("Creation is limited when the server does not say otherwise")
        } catch { XCTAssertEqual(error as? SharingError, .collectionPermissionDenied) }
        XCTAssertNil(api.lastCreateCollectionEncryptedName)
    }

    // MARK: - New items

    func testNewItemsGoOnlyIntoCollectionsThatAcceptThem() {
        let collections = [collection("w"), collection("r", readOnly: true)]
        XCTAssertEqual(NewItemPlacement.resolve(contextId: "w", collections: collections), .collection("w"))
        XCTAssertEqual(NewItemPlacement.resolve(contextId: "r", collections: collections), .folder(nil),
                       "a read-only collection is not passed on as a folder either")
        XCTAssertEqual(NewItemPlacement.resolve(contextId: "folder", collections: collections), .folder("folder"))
        XCTAssertEqual(NewItemPlacement.resolve(contextId: nil, collections: collections), .folder(nil))
    }

    // MARK: - Hidden passwords and AutoFill

    func testAutoFillStillOffersItemsWhosePasswordsAreHidden() {
        // As in Bitwarden: "hide passwords" means use without seeing, so fills stay allowed.
        XCTAssertTrue(login(org: nil, collections: []).offersAutoFill)
        XCTAssertTrue(login(access: ItemAccess(viewPassword: false)).offersAutoFill)
        XCTAssertFalse(login(access: ItemAccess(viewPassword: false)).canViewPassword(in: [collection()]),
                       "while the app itself still hides the password")
    }

    func testIndexAndArrayGiveTheSameAnswers() {
        let cases: [([OrgCollection], [String])] = [
            ([collection("a", readOnly: true, hidePasswords: true)], ["a"]),
            ([collection("a", readOnly: true), collection("b")], ["a", "b"]),
            ([collection("a", readOnly: true, hidePasswords: true)], ["a", "unknown"]),
            ([], ["a"]),
        ]
        for (collections, ids) in cases {
            let item = login(collections: ids)
            let index = CollectionIndex(collections)
            XCTAssertEqual(item.canEdit(in: index), item.canEdit(in: collections), "\(ids)")
            XCTAssertEqual(item.canViewPassword(in: index), item.canViewPassword(in: collections), "\(ids)")
            XCTAssertEqual(item.canDelete(in: index), item.canDelete(in: collections), "\(ids)")
            XCTAssertEqual(item.canRestore(in: index), item.canRestore(in: collections), "\(ids)")
        }
        let index = CollectionIndex([collection("a", readOnly: true, hidePasswords: true)])
        XCTAssertFalse(login(collections: ["a"]).canEdit(in: index), "every known collection read-only")
        XCTAssertTrue(login(collections: ["a", "unknown"]).canEdit(in: index), "unknown membership defers to the server")
        XCTAssertFalse(login(collections: ["a"]).canViewPassword(in: index))
        XCTAssertEqual(ItemPermissions(item: login(collections: ["a"]), collections: index),
                       ItemPermissions(item: login(collections: ["a"]), collections: [collection("a", readOnly: true, hidePasswords: true)]))
    }

    func testQuickTypeIndexKeepsHiddenPasswordItems() async {
        let store = RecordingStore()
        let sync = CredentialIdentitySync(store: store, order: { .favoritesFirst }, priorityFieldNames: { [] })
        await sync.replace(items: [login(access: ItemAccess(viewPassword: false))],
                           expectedGeneration: await sync.currentGeneration())
        let records = await store.records
        XCTAssertFalse(records.isEmpty, "use without seeing: a hidden password is still offered in QuickType")
    }

    private actor RecordingStore: CredentialIdentityStore {
        var records: [CredentialIdentityRecord] = []
        func replace(_ identities: [CredentialIdentityRecord]) async throws { records = identities }
    }
}
