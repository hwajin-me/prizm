import XCTest
@testable import VaultPass

/// Role-level collection rights. Per-collection rules (`manage`, custom grants, limits) are
/// covered in `CollectionPermissionTests`.
@MainActor
final class OrganizationEntityTests: XCTestCase {

    // MARK: - Role-level rights

    func testOwnerAndAdminAreAdmins() {
        XCTAssertTrue(Organization(id: "1", name: "Test", role: .owner).isAdmin)
        XCTAssertTrue(Organization(id: "1", name: "Test", role: .admin).isAdmin)
    }

    func testOtherRolesGetNoOrganizationWideCollectionRights() {
        // Bitwarden flexible collections: managers, users and custom members without grants
        // manage only collections assigned to them with Manage access.
        for role in [OrgRole.manager, .user, .custom] {
            let org = Organization(id: "1", name: "Test", role: role)
            XCTAssertFalse(org.isAdmin, "\(role)")
            XCTAssertFalse(org.canEditAnyCollection, "\(role)")
            XCTAssertFalse(org.canDeleteAnyCollection, "\(role)")
            XCTAssertFalse(org.canCreateCollections, "\(role)")
        }
    }

    // MARK: - OrgRole raw values

    func testOrgRoleRawValues() {
        XCTAssertEqual(OrgRole(rawValue: 0), .owner)
        XCTAssertEqual(OrgRole(rawValue: 1), .admin)
        XCTAssertEqual(OrgRole(rawValue: 2), .user)
        XCTAssertEqual(OrgRole(rawValue: 3), .manager)
        XCTAssertEqual(OrgRole(rawValue: 4), .custom)
    }
}
