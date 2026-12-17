import XCTest
@testable import VaultPass

/// Linked-item gating, the metadata index, sign-in providers and custom icon errors.
@MainActor
final class AuditRoundTests: XCTestCase {

    private func login(_ id: String, _ name: String, fields: [CustomField] = [], uris: [String] = [],
                       org: String? = nil, collections: [String] = []) -> VaultItem {
        VaultItem(id: id, name: name, isFavorite: false, isDeleted: false, creationDate: .now, revisionDate: .now,
                  content: .login(LoginContent(username: "u", password: "p", uris: uris.map { LoginURI(uri: $0, matchType: nil) },
                                               totp: nil, notes: nil, customFields: fields)),
                  organizationId: org, collectionIds: collections)
    }

    func testLinkedGateKeepsTheTargetsHiddenPasswords() {
        let own = SecretGate(isLocked: false, hiddenReason: nil)
        let target = SecretGate(isLocked: false, hiddenReason: ItemPermissions.hiddenSecretsReason)
        XCTAssertEqual(SecretGate.linked(own: own, target: target).hiddenReason, ItemPermissions.hiddenSecretsReason,
                       "a personal item linking to a hidden-password login must not reveal it")
        XCTAssertTrue(SecretGate.linked(own: SecretGate(isLocked: true), target: SecretGate()).isLocked,
                      "this item's re-prompt still applies")
    }

    func testMetadataIndexFindsLinksBothWays() {
        let a = login("a", "Alpha", fields: [CustomField(name: ItemMetadata.relatedName, value: "b", type: .text, linkedId: nil)])
        let b = login("b", "Beta")
        let c = login("c", "Gamma", fields: [CustomField(name: ItemMetadata.signInName, value: "item:b", type: .text, linkedId: nil)])
        let index = ItemMetadataIndex(items: [a, b, c])
        XCTAssertEqual(index.related(to: a).map(\.id), ["b"])
        XCTAssertEqual(index.related(to: b).map(\.id), ["a"], "reverse links come from the index, not a scan")
        XCTAssertEqual(index.dependents(of: "b").map(\.id), ["c"])
        XCTAssertNotNil(index.metadata["c"])
    }

    func testSignInProvidersMatchTheSafariFlow() {
        for name in ["Google", "Apple", "Microsoft", "GitHub", "Facebook", "Kakao", "NAVER", "LINE"] {
            XCTAssertEqual(SignInProviders.website(for: name)?.scheme, "https", name)
        }
        XCTAssertNotNil(SignInProviders.website(for: "naver"), "case-insensitive")
        XCTAssertNil(SignInProviders.website(for: "Unknown"))
        XCTAssertEqual(SignInProviders.website(of: login("x", "X", uris: ["ssh://host", "example.com"]))?.absoluteString,
                       "https://example.com", "server links are skipped, bare hosts become https")
    }

    func testInsecureIconAddressIsRefusedWithAReason() async {
        do {
            _ = try await MetadataIconLoader().fetch(URL(string: "http://example.com/icon.png")!)
            XCTFail("http must be refused")
        } catch {
            XCTAssertEqual(error as? MetadataIconError, .insecureAddress)
            XCTAssertNotNil((error as? MetadataIconError)?.errorDescription)
        }
    }
}
