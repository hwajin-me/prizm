import XCTest
@testable import VaultPass

final class LoginURIPolicyTests: XCTestCase {
    func testRecordRequiresServiceMatch() {
        let uris = [LoginURI(uri: "https://example.com", matchType: .never)]
        XCTAssertFalse(CredentialSelectionPolicy.matches(record: "a", requestedRecord: "a", uris: uris, services: ["https://example.com"]))
        XCTAssertFalse(CredentialSelectionPolicy.matches(record: "a", requestedRecord: "a", uris: uris, services: []))
        XCTAssertFalse(CredentialSelectionPolicy.matches(record: "a", requestedRecord: "b", uris: [], services: []))
    }
    func testNormalizedMatching() {
        XCTAssertTrue(LoginURI(uri: "EXAMPLE.com/login/", matchType: .exact).matches(service: "https://example.com/login/"))
        XCTAssertFalse(LoginURI(uri: "EXAMPLE.com/login/", matchType: .exact).matches(service: "https://example.com/login"),
                       "Path slashes are significant for exact rules")
        XCTAssertTrue(LoginURI(uri: "https://example.com", matchType: .exact).matches(service: "https://example.com/"),
                      "Only the empty path equals /")
        XCTAssertTrue(LoginURI(uri: "HTTPS://EXAMPLE.com/login/", matchType: .startsWith).matches(service: "https://example.com/login/next"))
        XCTAssertFalse(LoginURI(uri: "https://example.com/login", matchType: .startsWith).matches(service: "https://example.com:8443/login"))
        XCTAssertTrue(LoginURI(uri: "example.com", matchType: .host).matches(service: "http://example.com:80"))
        XCTAssertTrue(LoginURI(uri: "https://example.com", matchType: .host).matches(service: "https://example.com:443"))
        XCTAssertFalse(LoginURI(uri: "https://example.com", matchType: .host).matches(service: "http://example.com"))
    }
    func testHostPortAndDeniedSchemes() {
        for value in ["example.com:8080/login", "localhost:3000", "192.168.1.1:8080"] {
            XCTAssertEqual(LoginLink.classify(value), .web)
        }
        for scheme in ["nfs", "cifs", "applescript", "shortcuts", "x-apple.systempreferences", "file", "javascript", "data", "vbscript"] {
            XCTAssertEqual(LoginLink.classify(scheme + "://target"), .rejected)
        }
    }
    /// Owner decision: server addresses are launch links (with confirmation), never AutoFill.
    func testNetworkAddressesAreDeepLinksButNeverMatch() {
        for scheme in ["ssh", "sftp", "vnc", "smb", "afp", "ftp", "telnet"] {
            let value = scheme + "://admin@server.example:22/share"
            XCTAssertEqual(LoginLink.classify(value), .deepLink, scheme)
            XCTAssertTrue(LoginLink.isNetworkAddress(value))
            XCTAssertFalse(LoginURI(uri: value, matchType: nil).matches(service: value), "\(scheme) is never an AutoFill match")
            XCTAssertFalse(LoginURI(uri: value, matchType: nil).matches(service: "https://server.example"))
        }
        XCTAssertFalse(LoginLink.isNetworkAddress("myapp://open"))
        XCTAssertTrue(LoginURI(uri: "myapp://open", matchType: nil).matches(service: "myapp://open"), "other app links still match")
    }
    func testClassification() {
        XCTAssertEqual(LoginLink.classify("https://example.com"), .web)
        for value in ["myapp://path", "slack://", "zoommtg://join", "custom+app:abc"] {
            XCTAssertEqual(LoginLink.classify(value), .deepLink)
        }
        XCTAssertEqual(LoginLink.classify("androidapp://com.example"), .mobileApp)
        XCTAssertEqual(LoginLink.classify("iosapp://"), .mobileApp)
        for value in ["javascript:alert(1)", "data:text/plain,x", "file:///tmp/a", "otpauth://totp/x", "1bad://x"] {
            XCTAssertEqual(LoginLink.classify(value), .rejected)
        }
    }
    func testOSApplicationIdentifierMatching() {
        let uri = LoginURI(uri: "androidapp://com.example", matchType: nil)
        XCTAssertTrue(uri.matches(applicationIdentifier: "com.example"))
        XCTAssertFalse(uri.matches(applicationIdentifier: "com.example.other"))
        XCTAssertFalse(uri.matches(service: "https://com.example"))
    }
    func testMatchingSeparatesWebsitesAndApps() {
        XCTAssertFalse(LoginURI(uri: "slack://example.com", matchType: nil).matches(service: "https://example.com"))
        XCTAssertFalse(LoginURI(uri: "http://example.com", matchType: nil).matches(service: "slack://example.com"))
        XCTAssertTrue(LoginURI(uri: "androidapp://com.example", matchType: nil).matches(service: "androidapp://com.example"))
        XCTAssertFalse(LoginURI(uri: "androidapp://com.example", matchType: .never).matches(service: "androidapp://com.example"))
    }
}
