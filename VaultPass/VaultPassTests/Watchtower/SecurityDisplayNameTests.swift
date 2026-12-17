import Foundation
import XCTest
@testable import VaultPass

final class SecurityDisplayNameTests: XCTestCase {
    func testFallbackOrder() {
        XCTAssertEqual(name(title: " Example ", username: "user", uri: "https://example.com"), "Example")
        XCTAssertEqual(name(title: " \n", username: " user ", uri: "https://example.com"), "user")
        XCTAssertEqual(name(title: "", username: " ", uri: "https://example.com/private"), "example.com")
        XCTAssertEqual(name(title: "", username: nil, uri: "example.com/path"), "example.com")
        XCTAssertEqual(name(title: "", username: nil, uri: ""), "Untitled")
    }

    private func name(title: String, username: String?, uri: String) -> String {
        let item = VaultItem(id: "fixture", name: title, isFavorite: false, isDeleted: false,
                             creationDate: .distantPast, revisionDate: .distantPast,
                             content: .login(LoginContent(username: username, password: nil,
                                                          uris: [LoginURI(uri: uri, matchType: nil)],
                                                          totp: nil, notes: nil, customFields: [])))
        return SecurityCheckViewModel.displayName(for: item)
    }
}
